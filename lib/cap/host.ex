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
  way.
  """

  import Phoenix.Controller, only: [json: 2, put_flash: 3, redirect: 2]
  import Plug.Conn, only: [halt: 1, put_resp_content_type: 2, put_status: 2, send_resp: 3]

  @typedoc "Whoever is acting, as the application represents them."
  @type principal :: term()

  @typedoc "What is being acted on: an organization, a record, any term."
  @type context :: term()

  @doc "The principal of a request or a LiveView, read from the conn or socket."
  @callback principal(Plug.Conn.t() | Phoenix.LiveView.Socket.t()) :: principal()

  @doc """
  The capabilities the principal holds in the context, as one flat list.

  Called on every check, so a revoked right shows on the next one. Put an
  expensive decision behind `Cap.deferred/2`.
  """
  @callback capabilities(context(), principal()) :: Cap.capabilities()

  @typedoc "The kind of door that was denied."
  @type kind :: :controller_action

  @typedoc """
  What was denied: the `:module`, its `:action`, the module's `:authorize`
  configuration, and `:redirect` when that configuration sets a
  `redirect_path` and no `denial_response`: `{redirect_opts, {flash_level, message} | nil}`, the
  options for `Phoenix.Controller.redirect/2` and the flash the door chose.
  """
  @type details :: %{
          required(:module) => module(),
          required(:action) => atom(),
          required(:authorize) => map(),
          optional(:redirect) => {keyword(), {atom(), String.t()} | nil}
        }

  @doc """
  Answers a denied request and returns the conn.

  Cap halts the conn it gets back, so the action never runs, and the response
  must be sent here: a conn returned without one fails the request.
  """
  @callback deny(kind(), Plug.Conn.t(), details()) :: Plug.Conn.t()

  @doc false
  defmacro __using__(_opts) do
    quote do
      @behaviour Cap.Host

      @impl Cap.Host
      def deny(kind, conn, details), do: Cap.Host.default_deny(kind, conn, details)

      defoverridable deny: 3
    end
  end

  @default_flash "You are not authorized to access this page"

  @doc """
  The denial `use Cap.Host` answers with.

  A door whose configuration says `denial_response: :json` gets a JSON 404,
  `{"error": "not_found"}`. Otherwise a door with a `redirect_path` is
  redirected there with a flash, the door's own or an `:error` saying the
  page is not authorized, and a door without one gets a plain-text 404, so a
  denial does not confirm the record exists.
  """
  @spec default_deny(kind(), Plug.Conn.t(), details()) :: Plug.Conn.t()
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
end
