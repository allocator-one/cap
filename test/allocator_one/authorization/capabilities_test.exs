defmodule AllocatorOne.Authorization.CapabilitiesTest do
  @moduledoc """
  The framework entry point hands the adapter a `%Accounts.Scope{}` principal.
  """

  # Swaps the adapter through the application environment, so not async.
  use AllocatorOne.DataCase, async: false

  import AllocatorOne.AccountsFixtures
  import AllocatorOne.Authorization.Cap, only: [sigil_CAP: 2]
  import Mox

  alias AllocatorOne.Authorization.Capabilities
  alias AllocatorOne.Authorization.Capabilities.Mock, as: CapabilitiesMock

  setup :verify_on_exit!

  setup do
    Application.put_env(:allocator_one, :authorization_capabilities_adapter, CapabilitiesMock)
    on_exit(fn -> Application.delete_env(:allocator_one, :authorization_capabilities_adapter) end)
    :ok
  end

  describe "get_user_capabilities/2 with a scope" do
    test "hands the scope to the adapter unchanged" do
      scope = scope_fixture(confirmed_user_fixture())

      expect(CapabilitiesMock, :get_user_capabilities, fn :context, ^scope -> ~CAP(read) end)

      assert Capabilities.get_user_capabilities(:context, scope) == ~CAP(read)
    end

    test "flattens nested capability lists and drops nils" do
      scope = system_scope_fixture()

      expect(CapabilitiesMock, :get_user_capabilities, fn :context, ^scope -> [~CAP(read), nil, [~CAP(write)]] end)

      assert Capabilities.get_user_capabilities(:context, scope) == ~CAP(read write)
    end
  end
end
