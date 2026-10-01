defmodule AllocatorOne.Authorization.CapabilitiesTest do
  @moduledoc """
  The framework entry point hands the adapter a `%Accounts.Scope{}` principal.
  Covers the deprecated compatibility path that still accepts `%User{} | nil`.
  """

  # Swaps the adapter through the application environment, so not async.
  use AllocatorOne.DataCase, async: false

  import AllocatorOne.AccountsFixtures
  import AllocatorOne.Authorization.Cap, only: [sigil_CAP: 2]
  import Mox

  alias AllocatorOne.Accounts.Scope
  alias AllocatorOne.Accounts.User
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

  describe "get_user_capabilities/2 compatibility path (deprecated, IO-13978)" do
    test "wraps a user into a principal-only scope" do
      user = confirmed_user_fixture()

      expect(CapabilitiesMock, :get_user_capabilities, fn
        :context, %Scope{kind: :user, user: ^user, org: nil, membership: nil, impersonator: nil} -> ~CAP(read)
      end)

      assert Capabilities.get_user_capabilities(:context, user) == ~CAP(read)
    end

    test "wraps nil into an anonymous scope" do
      expect(CapabilitiesMock, :get_user_capabilities, fn :context, %Scope{kind: :anonymous, user: nil} -> [] end)

      assert Capabilities.get_user_capabilities(:context, nil) == []
    end

    test "forwards any other principal unchanged (test doubles)" do
      expect(CapabilitiesMock, :get_user_capabilities, fn :context, %{id: "double"} -> ~CAP(read) end)

      assert Capabilities.get_user_capabilities(:context, %{id: "double"}) == ~CAP(read)
    end

    test "wraps a suspended or bot user too; the boundary, not the wrapper, decides who may act" do
      suspended = %User{id: Ecto.UUID.generate(), is_suspended: true}
      bot = %User{id: Ecto.UUID.generate(), is_bot: true}

      expect(CapabilitiesMock, :get_user_capabilities, 2, fn
        :context, %Scope{user: %User{is_suspended: true}} -> ~CAP(read)
        :context, %Scope{user: %User{is_bot: true}} -> ~CAP(write)
      end)

      assert Capabilities.get_user_capabilities(:context, suspended) == ~CAP(read)
      assert Capabilities.get_user_capabilities(:context, bot) == ~CAP(write)
    end
  end
end
