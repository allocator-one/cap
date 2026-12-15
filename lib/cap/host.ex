defmodule Cap.Host do
  @moduledoc """
  What the application supplies to Cap: who is acting, and which capabilities
  they hold in a context.

  An application implements this behaviour once and hands the module to Cap
  wherever it authorizes. Cap never reads application configuration and knows
  nothing about users, sessions or tenants; everything it needs from the
  application comes through the host.

      defmodule MyAppWeb.Authorization do
        use Cap.Host

        @impl Cap.Host
        def principal(conn_or_socket), do: conn_or_socket.assigns[:current_user]

        @impl Cap.Host
        def capabilities(%Post{} = post, %User{} = user) do
          ~CAP(view_post) ++ Cap.deferred(~CAP(manage_post), fn -> post.author_id == user.id end)
        end

        def capabilities(_context, _principal), do: []
      end

  The principal is opaque to Cap: whatever `c:principal/1` returns is passed
  to `c:capabilities/2` unchanged, including `nil` for a visitor.

  `use Cap.Host` declares the behaviour and defines `c:deny/3` as
  `default_deny/3`, which the application overrides to render denials its own
  way, and `c:denial_responses/0` as `[:json]`.
  """

  import Phoenix.Controller, only: [json: 2, put_flash: 3, redirect: 2]
  import Plug.Conn, only: [halt: 1, put_resp_content_type: 2, put_status: 2, send_resp: 3]

  alias Phoenix.LiveView.Socket

  @typedoc "Whoever is acting, as the application represents them."
  @type principal :: term()

  @typedoc "What is being acted on: an organization, a record, any term."
  @type context :: term()

  @doc "The principal of a request or a LiveView, read from the conn or socket."
  @callback principal(Plug.Conn.t() | Socket.t()) :: principal()

  @doc """
  The capabilities the principal holds in the context, as one flat list.

  Called on every check, so a revoked right shows on the next one. Put an
  expensive decision behind `Cap.deferred/2`.
  """
  @callback capabilities(context(), principal()) :: Cap.capabilities()

  @typedoc "The kind of door that was denied."
  @type kind :: :controller_action | :live_action | :live_event | :live_info | :component_event

  @typedoc """
  What was denied: the `:module` and its `:authorize` configuration, with

    * `:action` for a controller action or a live action, `:event` for a
      LiveView event and `:message` for a message a LiveView received;
    * `:event` and `:view` for a LiveComponent's event: `:module` is the
      component and `:view` the LiveView it is rendered in. `:event` is `nil`
      when a component that checks an event itself reports its denial;
    * `:redirect`, `{redirect_opts, {flash_level, message} | nil}`: the
      options for `redirect/2` and the flash the door chose. A live action
      always has it. A controller action has it when its configuration sets a
      `redirect_path` and no `denial_response`.
  """
  @type details :: %{
          required(:module) => module(),
          required(:authorize) => map(),
          optional(:action) => atom(),
          optional(:event) => String.t() | nil,
          optional(:view) => module(),
          optional(:message) => term(),
          optional(:redirect) => {keyword(), {atom(), String.t()} | nil}
        }

  @doc """
  Answers a denial and returns the conn or the socket.

  Whatever comes back, the door stays shut: Cap halts it.

    * `:controller_action` gets the conn. The response must be sent here: a
      conn returned without one fails the request.
    * `:live_action` gets the socket of a mount or a patch, and must redirect
      it. Cap raises when the socket comes back without a redirect, since a
      denied patch would otherwise stay on the page.
    * `:live_event` and `:live_info` get the socket of an event or a message
      whose handler will not run. The LiveView stays up, so this is where the
      user is told, with a flash for instance.
    * `:component_event` gets the socket of a LiveComponent whose event
      handler will not run. A flash put on a component's socket is the
      component's own, so tell the user in whatever way the application
      shows a component's messages.
  """
  @callback deny(kind(), Plug.Conn.t() | Socket.t(), details()) ::
              Plug.Conn.t() | Socket.t()

  @doc """
  The values a controller's `denial_response` may take: the ones `c:deny/3`
  answers in a form of their own.

  A controller whose `authorize/0` sets any other value fails to compile, so
  a mistyped one is not quietly answered like a door that set none.
  `use Cap.Host` defines it as `[:json]`, which is what `default_deny/3`
  knows; a host that answers more values in its `c:deny/3` lists them here.
  A host that does not define it accepts `[:json]`.
  """
  @callback denial_responses() :: [term()]

  @optional_callbacks denial_responses: 0

  @doc false
  defmacro __using__(_opts) do
    quote do
      @behaviour Cap.Host

      @impl Cap.Host
      def deny(kind, conn_or_socket, details), do: Cap.Host.default_deny(kind, conn_or_socket, details)

      @impl Cap.Host
      def denial_responses, do: [:json]

      defoverridable deny: 3, denial_responses: 0
    end
  end

  @default_flash "You are not authorized to access this page"
  @default_event_flash "You are not authorized to perform this action"

  @doc """
  The denial `use Cap.Host` answers with.

  A door whose configuration says `denial_response: :json` gets a JSON 404,
  `{"error": "not_found"}`. Otherwise a door with a `redirect_path` is
  redirected there with a flash, the door's own or an `:error` saying the
  page is not authorized, and a door without one gets a plain-text 404, so a
  denial does not confirm the record exists.

  A denied live action is redirected to the LiveView's `redirect_path` with
  the same flash. A denied event or message leaves the LiveView where it is
  with an `:error` flash saying the action is not authorized, and so does a
  LiveComponent's denied event, on the component's own flash.
  """
  @spec default_deny(kind(), Plug.Conn.t() | Socket.t(), details()) ::
          Plug.Conn.t() | Socket.t()
  def default_deny(:controller_action, %Plug.Conn{} = conn, %{authorize: authz_config} = details) do
    case {Map.get(authz_config, :denial_response), Map.get(details, :redirect)} do
      {:json, _redirect} ->
        conn
        |> put_status(:not_found)
        |> json(%{error: "not_found"})
        |> halt()

      {_, nil} ->
        conn
        |> put_resp_content_type("text/plain")
        |> send_resp(:not_found, "Not Found")
        |> halt()

      {_, {redirect_opts, custom_flash}} ->
        {level, message} = custom_flash || {:error, @default_flash}

        conn
        |> put_flash(level, message)
        |> redirect(redirect_opts)
        |> halt()
    end
  end

  def default_deny(:live_action, socket, %{redirect: {redirect_opts, custom_flash}}) do
    {level, message} = custom_flash || {:error, @default_flash}

    socket
    |> Phoenix.LiveView.put_flash(level, message)
    |> Phoenix.LiveView.redirect(redirect_opts)
  end

  def default_deny(kind, socket, _details) when kind in [:live_event, :live_info, :component_event],
    do: Phoenix.LiveView.put_flash(socket, :error, @default_event_flash)
end
