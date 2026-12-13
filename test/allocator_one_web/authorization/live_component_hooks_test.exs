defmodule AllocatorOneWeb.Authorization.LiveComponentHooksTest do
  @moduledoc false
  # Adapter boundary: asserts the hooks' calls into a swapped global capabilities adapter.
  use AllocatorOne.DataCase, async: false

  import AllocatorOne.AccountsFixtures, only: [scope_fixture: 1]
  import AllocatorOne.Authorization.Cap, only: [sigil_CAP: 2]
  import ExUnit.CaptureLog
  import Mox

  alias AllocatorOne.Accounts.Scope
  alias AllocatorOne.Accounts.User
  alias AllocatorOne.Authorization.Capabilities.Mock, as: CapabilitiesMock
  alias AllocatorOneWeb.Authorization.LiveComponentHooks
  alias Cap.UnmappedEvent

  setup do
    Application.put_env(:allocator_one, :authorization_capabilities_adapter, CapabilitiesMock)

    on_exit(fn ->
      Application.delete_env(:allocator_one, :authorization_capabilities_adapter)
    end)
  end

  defmodule TestResource do
    @moduledoc false
    defstruct [:id, :owner_id, :public]
  end

  @event_denied_flash "You are not authorized to perform this action"

  defp build_socket(assigns) do
    lifecycle = %Phoenix.LiveView.Lifecycle{}
    private = %{lifecycle: lifecycle, conn_session: %{}, live_temp: %{}}
    component_module = Keyword.get(assigns, :__live_component__, TestLiveView)
    socket = %Phoenix.LiveView.Socket{view: component_module, router: AllocatorOneWeb.Router}
    live_action = Keyword.get(assigns, :live_action)
    host_uri = URI.parse("http://localhost:4000")
    socket = Phoenix.LiveView.Utils.configure_socket(socket, private, live_action, %{}, host_uri)

    assigns
    |> Keyword.delete(:live_action)
    |> Keyword.delete(:__live_component__)
    |> Enum.reduce(socket, fn {key, value}, acc ->
      Phoenix.Component.assign(acc, key, value)
    end)
  end

  describe "__authorize_event__/5 with simple capabilities" do
    defmodule SimpleActionComponent do
      @moduledoc false
      use AllocatorOneWeb, :live_component

      @impl true
      def authorize do
        %{
          event_context: %{
            default: fn socket, _params -> %{user: socket.assigns[:current_user]} end
          },
          event_mappings: %{
            "view" => %{default: ~CAP(read)},
            "create" => %{default: ~CAP(write)}
          }
        }
      end
    end

    test "allows event when user has required capabilities" do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read)
      end)

      socket =
        build_socket(current_user: %User{id: "user-1"}, __live_component__: SimpleActionComponent)

      super_fn = fn _event, _params, socket -> {:noreply, socket} end

      assert {:noreply, _socket} =
               LiveComponentHooks.__authorize_event__(
                 SimpleActionComponent,
                 "view",
                 %{},
                 socket,
                 super_fn
               )
    end

    @tag capture_log: true
    test "denies event when user lacks required capabilities" do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read)
      end)

      socket =
        build_socket(current_user: %User{id: "user-1"}, __live_component__: SimpleActionComponent)

      super_fn = fn _event, _params, socket -> {:noreply, socket} end

      assert {:noreply, denied_socket} =
               LiveComponentHooks.__authorize_event__(
                 SimpleActionComponent,
                 "create",
                 %{},
                 socket,
                 super_fn
               )

      assert denied_socket.assigns.flash == %{}
      assert_received {_, :error, @event_denied_flash}
    end

    @tag capture_log: true
    test "denies event for unauthenticated users" do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, %Scope{kind: :anonymous} ->
        []
      end)

      socket =
        build_socket(current_user: nil, __live_component__: SimpleActionComponent)

      super_fn = fn _event, _params, socket -> {:noreply, socket} end

      assert {:noreply, denied_socket} =
               LiveComponentHooks.__authorize_event__(
                 SimpleActionComponent,
                 "view",
                 %{},
                 socket,
                 super_fn
               )

      assert denied_socket.assigns.flash == %{}
      assert_received {_, :error, @event_denied_flash}
    end

    test "raises error when event is not in mappings" do
      socket =
        build_socket(current_user: %User{id: "user-1"}, __live_component__: SimpleActionComponent)

      super_fn = fn _event, _params, socket -> {:noreply, socket} end

      expected_error = """
      No authorization mapping for event "delete" in AllocatorOneWeb.Authorization.LiveComponentHooksTest.SimpleActionComponent.

      Existing mappings: "create", "view"

      To fix this, add a mapping in your authorize/0 callback:

          event_mappings: %{
            "delete" => %{default: ~CAP(write)},      # For simple capability checks
            # or
            "delete" => %{resource: ~CAP(write)},     # For resource-based checks
            # or
            "delete" => :skip                         # To skip authorization
          }
      """

      error =
        assert_raise UnmappedEvent, expected_error, fn ->
          LiveComponentHooks.__authorize_event__(
            SimpleActionComponent,
            "delete",
            %{},
            socket,
            super_fn
          )
        end

      assert %{module: SimpleActionComponent, event: "delete"} = error
    end
  end

  describe "use AllocatorOneWeb, :live_component" do
    defmodule WiredComponent do
      @moduledoc false
      use AllocatorOneWeb, :live_component

      @impl true
      def authorize do
        %{
          event_context: %{default: fn _socket, _params -> nil end},
          event_mappings: %{"save" => %{default: ~CAP(write)}}
        }
      end

      @impl true
      def handle_event("save", _params, socket), do: {:noreply, assign(socket, :saved, true)}
    end

    test "checks an event against the component's current_scope before its handler runs" do
      scope = scope_fixture(%User{id: "user-1"})
      socket = build_socket(current_scope: scope, __live_component__: WiredComponent)

      expect(CapabilitiesMock, :get_user_capabilities, fn _context, ^scope -> ~CAP(write) end)
      assert {:noreply, %{assigns: %{saved: true}}} = WiredComponent.handle_event("save", %{}, socket)

      expect(CapabilitiesMock, :get_user_capabilities, fn _context, ^scope -> ~CAP(read) end)

      log =
        capture_log(fn ->
          assert {:noreply, denied} = WiredComponent.handle_event("save", %{}, socket)
          refute Map.has_key?(denied.assigns, :saved)
        end)

      assert log =~ "Authorization denied for component event"
      assert log =~ "user_id=user-1"
      assert_received {_, :error, @event_denied_flash}
    end

    test "fails the build for an event the component handles without a mapping" do
      msg =
        ~r/No authorization mapping for event "test_event" in AllocatorOneWeb.Authorization.LiveComponentHooksTest.TestComponent/

      assert_raise ArgumentError, msg, fn ->
        defmodule TestComponent do
          @moduledoc false
          use AllocatorOneWeb, :live_component

          @impl true
          def authorize do
            %{}
          end

          def handle_event("test_event", _params, socket), do: {:noreply, socket}
        end
      end
    end
  end

  describe "principal" do
    test "prefers the component's current_scope over current_user" do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, %Scope{user: %User{id: "scope-user"}} ->
        ~CAP(read)
      end)

      socket =
        build_socket(
          current_scope: scope_fixture(%User{id: "scope-user"}),
          current_user: %User{id: "other-user"},
          __live_component__: __MODULE__.SimpleActionComponent
        )

      super_fn = fn _event, _params, socket -> {:noreply, socket} end

      assert {:noreply, _socket} =
               LiveComponentHooks.__authorize_event__(__MODULE__.SimpleActionComponent, "view", %{}, socket, super_fn)
    end

    test "an explicit nil current_scope is a visitor even when current_user is assigned" do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, %Scope{kind: :anonymous} -> [] end)

      socket =
        build_socket(
          current_scope: nil,
          current_user: %User{id: "user-1"},
          __live_component__: __MODULE__.SimpleActionComponent
        )

      super_fn = fn _event, _params, socket -> {:noreply, socket} end

      log =
        capture_log(fn ->
          assert {:noreply, _socket} =
                   LiveComponentHooks.__authorize_event__(__MODULE__.SimpleActionComponent, "view", %{}, socket, super_fn)
        end)

      assert log =~ "Authorization denied for component event"
    end

    test "a component without current_scope is a visitor; current_user is not consulted" do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, %Scope{kind: :anonymous} -> [] end)

      socket = build_socket(current_user: %User{id: "user-1"}, __live_component__: __MODULE__.SimpleActionComponent)
      super_fn = fn _event, _params, socket -> {:noreply, socket} end

      log =
        capture_log(fn ->
          assert {:noreply, _socket} =
                   LiveComponentHooks.__authorize_event__(__MODULE__.SimpleActionComponent, "view", %{}, socket, super_fn)
        end)

      assert log =~ "Authorization denied for component event"
      refute log =~ "user_id="
    end

    test "update/2 of an authorized component raises in dev/test when current_scope is missing" do
      socket = build_socket(__live_component__: __MODULE__.SimpleActionComponent)

      assert_raise ArgumentError, ~r/current_scope missing/, fn ->
        __MODULE__.SimpleActionComponent.update(%{id: "simple", current_user: %User{id: "user-1"}}, socket)
      end
    end

    test "update/2 keeps the parent's current_scope on the socket even when the component copies assigns selectively" do
      defmodule SelectiveUpdateComponent do
        @moduledoc false
        use AllocatorOneWeb, :live_component

        @impl true
        def authorize, do: %{event_context: %{default: fn _socket, _params -> nil end}, event_mappings: %{}}

        @impl true
        def update(assigns, socket), do: {:ok, Phoenix.Component.assign(socket, :label, assigns.label)}

        @impl true
        def render(assigns), do: ~H"<div>{@label}</div>"
      end

      scope = scope_fixture(%User{id: "user-1"})
      socket = build_socket(__live_component__: SelectiveUpdateComponent)

      assert {:ok, updated} = SelectiveUpdateComponent.update(%{id: "s", label: "x", current_scope: scope}, socket)
      assert updated.assigns.current_scope == scope
      assert updated.assigns.label == "x"
    end

    test "update/2 accepts current_scope, including an explicit nil, and partial updates once mounted" do
      scope = scope_fixture(%User{id: "user-1"})
      socket = build_socket(__live_component__: __MODULE__.SimpleActionComponent)

      assert {:ok, mounted} = __MODULE__.SimpleActionComponent.update(%{id: "simple", current_scope: scope}, socket)
      assert mounted.assigns.current_scope == scope

      assert {:ok, _socket} = __MODULE__.SimpleActionComponent.update(%{id: "simple", current_scope: nil}, socket)

      # a send_update/2 carries only the changed assigns
      assert {:ok, updated} = __MODULE__.SimpleActionComponent.update(%{label: "renamed"}, mounted)
      assert updated.assigns.label == "renamed"
    end
  end
end
