defmodule AllocatorOneWeb.Authorization.ControllerPlug do
  @moduledoc """
  Plug for controller authorization: `Cap.Controller.Plug` with the
  application's host (`AllocatorOneWeb.Authorization.Host`).

  Automatically plugged via `use AllocatorOneWeb, :controller`.
  See `AllocatorOneWeb.Authorization.Controller` for usage documentation.
  """
  @behaviour Plug

  alias AllocatorOneWeb.Authorization.Host

  @impl Plug
  def init(opts), do: opts

  @impl Plug
  def call(conn, _opts), do: Cap.Controller.Plug.call(conn, Host)
end
