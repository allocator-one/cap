defmodule AllocatorOne.Authorization.Capabilities do
  @moduledoc """
  Provides capabilities for users based on context (e.g., Org).

  Uses an adapter pattern for testability via Mox.
  """

  alias AllocatorOne.Accounts.User
  alias AllocatorOne.Authorization.CapabilitiesImpl

  @type context :: any() | nil

  @callback get_user_capabilities(context(), User.t() | nil) :: [atom()]

  @doc """
  Returns a list of capabilities for the given user in the given context.
  """
  @spec get_user_capabilities(context(), User.t() | nil) :: [atom()]
  def get_user_capabilities(context, user) do
    adapter().get_user_capabilities(context, user)
  end

  defp adapter do
    Application.get_env(:allocator_one, :authorization_capabilities_adapter, CapabilitiesImpl)
  end
end
