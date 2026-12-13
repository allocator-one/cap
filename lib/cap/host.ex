defmodule Cap.Host do
  @moduledoc """
  What the application supplies to Cap: who is acting, and which capabilities
  they hold in a context.

  An application implements this behaviour once and hands the module to Cap
  wherever it authorizes. Cap never reads application configuration and knows
  nothing about users, sessions or tenants; everything it needs from the
  application comes through the host.

      defmodule MyAppWeb.Authorization do
        @behaviour Cap.Host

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
  """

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
end
