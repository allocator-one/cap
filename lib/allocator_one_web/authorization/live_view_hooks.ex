defmodule AllocatorOneWeb.Authorization.LiveViewHooks do
  @moduledoc """
  LiveView on_mount hook for authorization: `Cap.LiveView.Hooks` with the
  application's host (`AllocatorOneWeb.Authorization.Host`).

  It first keeps the token of an emailed link from the session
  (`AllocatorOneWeb.TokenLink`), which every LiveView that mounts this hook
  relies on, whether or not it defines `authorize/0`.

  Automatically mounted via `use AllocatorOneWeb, :live_view`.
  See `AllocatorOneWeb.Authorization.LiveView` for usage documentation.
  """

  alias AllocatorOneWeb.Authorization.Host
  alias AllocatorOneWeb.TokenLink

  def on_mount(:default, params, session, socket) do
    socket = TokenLink.assign_session_token(socket, session)

    Cap.LiveView.Hooks.on_mount(Host, params, session, socket)
  end
end
