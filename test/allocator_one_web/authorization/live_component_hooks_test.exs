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
  alias AllocatorOneWeb.Authorization.UnmappedEvent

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

  describe "__authorize_event__/5 with :skip" do
    defmodule SkipEventComponent do
      @moduledoc false
      use AllocatorOneWeb, :live_component

      @impl true
      def authorize do
        %{
          event_context: %{
            default: fn socket, _params -> %{user: socket.assigns[:current_user]} end
          },
          event_mappings: %{
            "create" => %{default: ~CAP(write)},
            "debug" => :skip
          }
        }
      end
    end

    test "skips authorization when event mapping is :skip" do
      socket =
        build_socket(current_user: %User{id: "user-1"}, __live_component__: SkipEventComponent)

      super_called = :atomics.new(1, [])

      super_fn = fn _event, _params, socket ->
        :atomics.add(super_called, 1, 1)
        {:noreply, socket}
      end

      assert {:noreply, _socket} =
               LiveComponentHooks.__authorize_event__(
                 SkipEventComponent,
                 "debug",
                 %{},
                 socket,
                 super_fn
               )

      assert :atomics.get(super_called, 1) == 1
    end

    test "skips authorization even for unauthenticated users when :skip" do
      socket =
        build_socket(current_user: nil, __live_component__: SkipEventComponent)

      super_called = :atomics.new(1, [])

      super_fn = fn _event, _params, socket ->
        :atomics.add(super_called, 1, 1)
        {:noreply, socket}
      end

      assert {:noreply, _socket} =
               LiveComponentHooks.__authorize_event__(
                 SkipEventComponent,
                 "debug",
                 %{},
                 socket,
                 super_fn
               )

      assert :atomics.get(super_called, 1) == 1
    end
  end

  describe "__authorize_event__/5 with resource context" do
    defmodule FetcherComponent do
      @moduledoc false
      use AllocatorOneWeb, :live_component

      alias AllocatorOneWeb.Authorization.LiveComponentHooksTest.TestResource

      @impl true
      def authorize do
        %{
          event_context: %{
            resource: &fetch_resource/2
          },
          event_mappings: %{
            "delete" => %{resource: ~CAP(write)},
            "view" => %{resource: ~CAP(read)}
          }
        }
      end

      defp fetch_resource(_socket, params) do
        %TestResource{id: params["id"], owner_id: "user-123", public: false}
      end
    end

    test "fetches resource and allows when user has required capabilities" do
      expect(CapabilitiesMock, :get_user_capabilities, fn %TestResource{owner_id: "user-123"}, _user ->
        ~CAP(read write)
      end)

      socket =
        build_socket(current_user: %User{id: "user-123"}, __live_component__: FetcherComponent)

      super_fn = fn _event, _params, socket -> {:noreply, socket} end

      assert {:noreply, _socket} =
               LiveComponentHooks.__authorize_event__(
                 FetcherComponent,
                 "delete",
                 %{"id" => "resource-1"},
                 socket,
                 super_fn
               )
    end

    @tag capture_log: true
    test "fetches resource and denies when user lacks required capabilities" do
      expect(CapabilitiesMock, :get_user_capabilities, fn %TestResource{}, _user ->
        ~CAP(read)
      end)

      socket =
        build_socket(current_user: %User{id: "other-user"}, __live_component__: FetcherComponent)

      super_fn = fn _event, _params, socket -> {:noreply, socket} end

      assert {:noreply, denied_socket} =
               LiveComponentHooks.__authorize_event__(
                 FetcherComponent,
                 "delete",
                 %{"id" => "resource-1"},
                 socket,
                 super_fn
               )

      assert denied_socket.assigns.flash == %{}
      assert_received {_, :error, @event_denied_flash}
    end

    test "allows access with sufficient capabilities for any resource" do
      expect(CapabilitiesMock, :get_user_capabilities, fn %TestResource{}, _user ->
        ~CAP(read write)
      end)

      socket =
        build_socket(current_user: %User{id: "admin-1"}, __live_component__: FetcherComponent)

      super_fn = fn _event, _params, socket -> {:noreply, socket} end

      assert {:noreply, _socket} =
               LiveComponentHooks.__authorize_event__(
                 FetcherComponent,
                 "delete",
                 %{"id" => "resource-1"},
                 socket,
                 super_fn
               )
    end
  end

  describe "__authorize_event__/5 with socket assign context" do
    defmodule AssignFetcherComponent do
      @moduledoc false
      use AllocatorOneWeb, :live_component

      @impl true
      def authorize do
        %{
          event_context: %{
            item: &item_from_assign/2
          },
          event_mappings: %{
            "update" => %{item: ~CAP(write)}
          }
        }
      end

      defp item_from_assign(socket, _params) do
        socket.assigns.item
      end
    end

    test "uses resource from assigns and allows when authorized" do
      expect(CapabilitiesMock, :get_user_capabilities, fn %{owner_id: "user-123"}, _user ->
        ~CAP(write)
      end)

      socket =
        build_socket(
          current_user: %User{id: "user-123"},
          item: %{id: "item-1", owner_id: "user-123"},
          __live_component__: AssignFetcherComponent
        )

      super_fn = fn _event, _params, socket -> {:noreply, socket} end

      assert {:noreply, _socket} =
               LiveComponentHooks.__authorize_event__(
                 AssignFetcherComponent,
                 "update",
                 %{},
                 socket,
                 super_fn
               )
    end

    test "uses resource from assigns and denies when not authorized" do
      expect(CapabilitiesMock, :get_user_capabilities, fn %{owner_id: "user-123"}, _user ->
        []
      end)

      socket =
        build_socket(
          current_scope: scope_fixture(%User{id: "other-user"}),
          item: %{id: "item-1", owner_id: "user-123"},
          __live_component__: AssignFetcherComponent
        )

      super_fn = fn _event, _params, socket -> {:noreply, socket} end

      log =
        capture_log(fn ->
          assert {:noreply, denied_socket} =
                   LiveComponentHooks.__authorize_event__(
                     AssignFetcherComponent,
                     "update",
                     %{},
                     socket,
                     super_fn
                   )

          assert denied_socket.assigns.flash == %{}
          assert_received {_, :error, @event_denied_flash}
        end)

      assert log =~ "Authorization denied for component event"
      assert log =~ "denied_module="
      assert log =~ "user_id=other-user"
    end
  end

  describe "super_fn is called with correct arguments" do
    defmodule SuperArgsComponent do
      @moduledoc false
      use AllocatorOneWeb, :live_component

      @impl true
      def authorize do
        %{
          event_context: %{
            default: fn socket, _params -> %{user: socket.assigns[:current_user]} end
          },
          event_mappings: %{
            "test_event" => %{default: ~CAP(read)}
          }
        }
      end
    end

    test "passes event, params, and socket to super_fn" do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read)
      end)

      socket =
        build_socket(current_user: %User{id: "user-1"}, __live_component__: SuperArgsComponent)

      received_args = :ets.new(:received_args, [:set, :public])

      super_fn = fn event, params, socket ->
        :ets.insert(received_args, {:event, event})
        :ets.insert(received_args, {:params, params})
        :ets.insert(received_args, {:socket_id, socket.id})
        {:noreply, socket}
      end

      params = %{"key" => "value"}

      {:noreply, _socket} =
        LiveComponentHooks.__authorize_event__(
          SuperArgsComponent,
          "test_event",
          params,
          socket,
          super_fn
        )

      assert [{:event, "test_event"}] = :ets.lookup(received_args, :event)
      assert [{:params, ^params}] = :ets.lookup(received_args, :params)
      assert [{:socket_id, _}] = :ets.lookup(received_args, :socket_id)

      :ets.delete(received_args)
    end
  end

  describe "complete authorization flow" do
    defmodule CompleteComponent do
      @moduledoc false
      use AllocatorOneWeb, :live_component

      @impl true
      def authorize do
        %{
          event_context: %{
            default: fn socket, _params -> %{user: socket.assigns[:current_user]} end,
            item: &fetch_item/2
          },
          event_mappings: %{
            "view" => %{default: ~CAP(read)},
            "create" => %{default: ~CAP(write)},
            "delete" => %{item: ~CAP(write)},
            "expand" => :skip
          }
        }
      end

      defp fetch_item(socket, _params), do: socket.assigns.item
    end

    test "user with read capability can trigger read events" do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read)
      end)

      socket =
        build_socket(current_user: %User{id: "user-1"}, __live_component__: CompleteComponent)

      super_fn = fn _event, _params, socket -> {:noreply, socket} end

      assert {:noreply, _socket} =
               LiveComponentHooks.__authorize_event__(CompleteComponent, "view", %{}, socket, super_fn)
    end

    @tag capture_log: true
    test "user without write capability cannot trigger write events" do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read)
      end)

      socket =
        build_socket(current_user: %User{id: "user-1"}, __live_component__: CompleteComponent)

      super_fn = fn _event, _params, socket -> {:noreply, socket} end

      assert {:noreply, denied_socket} =
               LiveComponentHooks.__authorize_event__(CompleteComponent, "create", %{}, socket, super_fn)

      assert denied_socket.assigns.flash == %{}
      assert_received {_, :error, @event_denied_flash}
    end

    test "user with write capability on item can delete it" do
      expect(CapabilitiesMock, :get_user_capabilities, fn %{owner_id: "owner-1"}, _user ->
        ~CAP(read write)
      end)

      socket =
        build_socket(
          current_user: %User{id: "owner-1"},
          item: %{id: "item-1", owner_id: "owner-1"},
          __live_component__: CompleteComponent
        )

      super_fn = fn _event, _params, socket -> {:noreply, socket} end

      assert {:noreply, _socket} =
               LiveComponentHooks.__authorize_event__(CompleteComponent, "delete", %{}, socket, super_fn)
    end

    @tag capture_log: true
    test "user without write capability on item cannot delete it" do
      expect(CapabilitiesMock, :get_user_capabilities, fn %{owner_id: "owner-1"}, _user ->
        ~CAP(read)
      end)

      socket =
        build_socket(
          current_user: %User{id: "other-user"},
          item: %{id: "item-1", owner_id: "owner-1"},
          __live_component__: CompleteComponent
        )

      super_fn = fn _event, _params, socket -> {:noreply, socket} end

      assert {:noreply, denied_socket} =
               LiveComponentHooks.__authorize_event__(CompleteComponent, "delete", %{}, socket, super_fn)

      assert denied_socket.assigns.flash == %{}
      assert_received {_, :error, @event_denied_flash}
    end

    test "user with all capabilities can perform all actions" do
      expect(CapabilitiesMock, :get_user_capabilities, 2, fn _context, _user ->
        ~CAP(read write)
      end)

      socket =
        build_socket(
          current_user: %User{id: "admin-1"},
          item: %{id: "item-1", owner_id: "someone-else"},
          __live_component__: CompleteComponent
        )

      super_fn = fn _event, _params, socket -> {:noreply, socket} end

      assert {:noreply, _socket} =
               LiveComponentHooks.__authorize_event__(CompleteComponent, "create", %{}, socket, super_fn)

      assert {:noreply, _socket} =
               LiveComponentHooks.__authorize_event__(CompleteComponent, "delete", %{}, socket, super_fn)
    end

    test "skipped events work for anyone" do
      socket =
        build_socket(current_user: nil, __live_component__: CompleteComponent)

      super_fn = fn _event, _params, socket -> {:noreply, socket} end

      assert {:noreply, _socket} =
               LiveComponentHooks.__authorize_event__(CompleteComponent, "expand", %{}, socket, super_fn)
    end
  end

  describe "config validation errors" do
    defmodule MissingEventMappingsComponent do
      @moduledoc false
      use AllocatorOneWeb, :live_component

      @impl true
      def authorize do
        %{
          event_context: %{
            default: fn socket, _params -> %{user: socket.assigns[:current_user]} end
          }
          # event_mappings: missing!
        }
      end
    end

    defmodule MissingBothKeysComponent do
      @moduledoc false
      use AllocatorOneWeb, :live_component

      @impl true
      def authorize do
        %{
          # event_context: missing!
          # event_mappings: missing!
        }
      end
    end

    test "raises error when event_mappings is missing" do
      socket = build_socket(current_user: %User{id: "user-1"}, __live_component__: MissingEventMappingsComponent)
      super_fn = fn _event, _params, socket -> {:noreply, socket} end

      expected_error = """
      Missing required authorization config keys :event_mappings in AllocatorOneWeb.Authorization.LiveComponentHooksTest.MissingEventMappingsComponent.

      Your authorize/0 callback must return a map with these required keys:

          def authorize do
            %{
              event_context: %{                       # Required: map of context functions
                default: fn socket, params -> ... end # Context function: (socket, params) -> context
              },
              event_mappings: %{                      # Required: event_name -> capability map
                "create" => %{default: ~CAP(write)},  # Simple capability check
                "delete" => %{resource: ~CAP(write)}, # Resource-based check
                "debug" => :skip                      # Skip authorization
              }
            }
          end
      """

      assert_raise ArgumentError, expected_error, fn ->
        LiveComponentHooks.__authorize_event__(MissingEventMappingsComponent, "view", %{}, socket, super_fn)
      end
    end

    test "raises error listing all missing keys when both are missing" do
      socket = build_socket(current_user: %User{id: "user-1"}, __live_component__: MissingBothKeysComponent)
      super_fn = fn _event, _params, socket -> {:noreply, socket} end

      expected_error = """
      Missing required authorization config keys :event_mappings, :event_context in AllocatorOneWeb.Authorization.LiveComponentHooksTest.MissingBothKeysComponent.

      Your authorize/0 callback must return a map with these required keys:

          def authorize do
            %{
              event_context: %{                       # Required: map of context functions
                default: fn socket, params -> ... end # Context function: (socket, params) -> context
              },
              event_mappings: %{                      # Required: event_name -> capability map
                "create" => %{default: ~CAP(write)},  # Simple capability check
                "delete" => %{resource: ~CAP(write)}, # Resource-based check
                "debug" => :skip                      # Skip authorization
              }
            }
          end
      """

      assert_raise ArgumentError, expected_error, fn ->
        LiveComponentHooks.__authorize_event__(MissingBothKeysComponent, "view", %{}, socket, super_fn)
      end
    end
  end

  describe "compile-time validation" do
    test "validates event handlers in live components are mapped" do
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

    test "validates event_context must be a map" do
      expected_error = """
      Missing or invalid :event_context in AllocatorOneWeb.Authorization.LiveComponentHooksTest.TestComponent3.

      :event_context must be a map of context functions when :event_mappings is present.

      To fix this, add :event_context in your authorize/0 callback:

          event_context: %{
            default: &my_context_function/2
          }
      """

      assert_raise ArgumentError, expected_error, fn ->
        defmodule TestComponent3 do
          @moduledoc false
          use AllocatorOneWeb, :live_component

          @impl true
          def authorize do
            %{
              event_context: :not_a_map,
              event_mappings: %{
                "create" => %{default: ~CAP(write)}
              }
            }
          end

          def handle_event("create", _params, socket), do: {:noreply, socket}
        end
      end
    end

    test "validates event_mappings requires event_context" do
      expected_error = """
      Missing or invalid :event_context in AllocatorOneWeb.Authorization.LiveComponentHooksTest.TestComponent2.

      :event_context must be a map of context functions when :event_mappings is present.

      To fix this, add :event_context in your authorize/0 callback:

          event_context: %{
            default: &my_context_function/2
          }
      """

      assert_raise ArgumentError, expected_error, fn ->
        defmodule TestComponent2 do
          @moduledoc false
          use AllocatorOneWeb, :live_component

          @impl true
          def authorize do
            %{
              event_mappings: %{
                "create" => %{default: ~CAP(write)}
              }
            }
          end

          def handle_event("create", _params, socket), do: {:noreply, socket}
        end
      end
    end

    test "raises when event_mappings contains a bare capability" do
      msg =
        ~r/Invalid bare capability :write in context :default of "create" in AllocatorOneWeb.Authorization.LiveComponentHooksTest.TestComponent4/

      assert_raise ArgumentError, msg, fn ->
        defmodule TestComponent4 do
          @moduledoc false
          use AllocatorOneWeb, :live_component

          @impl true
          def authorize do
            %{
              event_context: %{
                default: fn _socket, _params -> %{} end
              },
              event_mappings: %{
                "create" => %{default: [:write]}
              }
            }
          end

          def handle_event("create", _params, socket), do: {:noreply, socket}
        end
      end
    end

    test "raises when event_mappings references undefined context key" do
      expected_error = """
      Missing context function for :resource in :event_context in AllocatorOneWeb.Authorization.LiveComponentHooksTest.TestComponent5.

      To fix this, add :resource in the :event_context authorize/0 callback:

        event_context: %{
          resource: &my_context_function/2
        }
      """

      assert_raise ArgumentError, expected_error, fn ->
        defmodule TestComponent5 do
          @moduledoc false
          use AllocatorOneWeb, :live_component

          @impl true
          def authorize do
            %{
              event_context: %{
                default: fn _socket, _params -> %{} end
              },
              event_mappings: %{
                "delete" => %{resource: ~CAP(write)}
              }
            }
          end

          def handle_event("delete", _params, socket), do: {:noreply, socket}
        end
      end
    end

    test "raises when using unknown ~CAP capability" do
      assert_raise ArgumentError, ~r/unknown capability "delete"/, fn ->
        defmodule TestComponent6 do
          @moduledoc false
          use AllocatorOneWeb, :live_component

          @impl true
          def authorize do
            %{
              event_context: %{
                default: fn _socket, _params -> %{} end
              },
              event_mappings: %{
                "view" => %{default: ~CAP(delete)}
              }
            }
          end

          def handle_event("view", _params, socket), do: {:noreply, socket}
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
