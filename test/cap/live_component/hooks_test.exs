defmodule Cap.LiveComponent.HooksTest.Registry do
  @moduledoc false
  use Cap.Registry, capabilities: [:read, :write]
end

defmodule Cap.LiveComponent.HooksTest.Host do
  @moduledoc false
  use Cap.Host

  @impl Cap.Host
  def principal(%{assigns: assigns}), do: assigns[:host_principal]

  # What the principal holds is whatever the test said with `hold/1`, kept in
  # the test process: the hooks run there.
  @impl Cap.Host
  def capabilities(context, principal), do: Process.get(__MODULE__).(context, principal)

  def itself, do: __MODULE__
end

defmodule Cap.LiveComponent.HooksTest.Component do
  @moduledoc false
  defmacro __using__(opts) do
    opts =
      opts
      |> Keyword.put_new(:host, Cap.LiveComponent.HooksTest.Host)
      |> Keyword.put_new(:principal_assign, :current_user)

    quote do
      use Phoenix.LiveComponent
      use Cap.LiveComponent, unquote(opts)

      import Cap.LiveComponent.HooksTest.Registry, only: [sigil_CAP: 2]
    end
  end
end

# An application's own `@before_compile` callback, naming its host by an
# expression instead of a module.
defmodule Cap.LiveComponent.HooksTest.QuotedHost do
  @moduledoc false
  defmacro __before_compile__(env) do
    Cap.LiveComponent.Wrapper.__wrap__(
      env,
      quote(do: Cap.LiveComponent.HooksTest.Host.itself()),
      principal_assign: :current_user
    )
  end
end

defmodule Cap.LiveComponent.HooksTest do
  use ExUnit.Case, async: true

  import Cap.LiveComponent.HooksTest.Registry, only: [sigil_CAP: 2]

  alias Cap.LiveComponent.Hooks
  alias Cap.LiveComponent.HooksTest.Component
  alias Cap.LiveComponent.HooksTest.Host
  alias Cap.UnmappedEvent
  alias Phoenix.LiveView.Socket

  # While Cap lives in this repository the application's telemetry handler is
  # attached in its tests too, and logs every denial.
  @moduletag capture_log: true

  @event_denied_flash "You are not authorized to perform this action"

  defp hold(capabilities_fn), do: Process.put(Host, capabilities_fn)

  defp build_socket(assigns \\ []) do
    private = %{lifecycle: %Phoenix.LiveView.Lifecycle{}, conn_session: %{}, live_temp: %{}}
    socket = %Socket{view: ParentLive}
    socket = Phoenix.LiveView.Utils.configure_socket(socket, private, nil, %{}, URI.parse("http://localhost:4000"))

    Enum.reduce(assigns, socket, fn {key, value}, acc -> Phoenix.Component.assign(acc, key, value) end)
  end

  # Stands for the component's own handle_event/3 and tells the test it ran.
  defp handler do
    test_pid = self()

    fn event, params, socket ->
      send(test_pid, {:handled, event, params})
      {:noreply, socket}
    end
  end

  defmodule ItemComponent do
    @moduledoc false
    use Component

    @impl Cap.LiveComponent
    def authorize do
      %{
        event_context: %{
          default: fn socket, _params -> {:org, socket.assigns[:org]} end,
          item: fn _socket, params -> {:item, params["id"]} end
        },
        event_mappings: %{
          "view" => %{default: ~CAP(read)},
          "delete" => %{default: ~CAP(read), item: ~CAP(write)},
          "expand" => :skip,
          "nothing" => %{}
        }
      }
    end

    @impl Phoenix.LiveComponent
    def handle_event("view", _params, socket), do: {:noreply, Phoenix.Component.assign(socket, :ran, "view")}
    def handle_event("delete", _params, socket), do: {:noreply, Phoenix.Component.assign(socket, :ran, "delete")}
    def handle_event("expand", _params, socket), do: {:noreply, Phoenix.Component.assign(socket, :ran, "expand")}
    def handle_event("nothing", _params, socket), do: {:noreply, socket}
  end

  describe "__authorize_event__/7" do
    test "runs the handler with the event, the params and the socket when the principal holds the capabilities" do
      hold(fn {:org, "org-1"}, "user-1" -> ~CAP(read) end)
      socket = build_socket(current_user: "user-1", org: "org-1")

      assert {:noreply, ^socket} =
               Hooks.__authorize_event__(Host, :current_user, ItemComponent, "view", %{"a" => 1}, socket, handler())

      assert_received {:handled, "view", %{"a" => 1}}
    end

    test "requires the capabilities of every context the event names" do
      hold(fn
        {:org, _org}, _principal -> ~CAP(read)
        {:item, "item-1"}, _principal -> ~CAP(write)
        {:item, _other}, _principal -> ~CAP(read)
      end)

      socket = build_socket(current_user: "user-1")

      assert {:noreply, _socket} =
               Hooks.__authorize_event__(
                 Host,
                 :current_user,
                 ItemComponent,
                 "delete",
                 %{"id" => "item-1"},
                 socket,
                 handler()
               )

      assert_received {:handled, "delete", _params}

      assert {:noreply, denied} =
               Hooks.__authorize_event__(
                 Host,
                 :current_user,
                 ItemComponent,
                 "delete",
                 %{"id" => "item-2"},
                 socket,
                 handler()
               )

      refute_received {:handled, "delete", _params}
      assert denied.assigns.flash == %{"error" => @event_denied_flash}
    end

    test "hands a denial to the host's deny/3 and does not run the handler" do
      hold(fn _context, _principal -> [] end)
      socket = build_socket(current_user: "user-1")

      assert {:noreply, denied} =
               Hooks.__authorize_event__(Host, :current_user, ItemComponent, "view", %{}, socket, handler())

      refute_received {:handled, _event, _params}
      assert denied.assigns.flash == %{"error" => @event_denied_flash}
    end

    test "runs an event mapped to :skip without asking the host" do
      socket = build_socket()

      assert {:noreply, _socket} =
               Hooks.__authorize_event__(Host, :current_user, ItemComponent, "expand", %{}, socket, handler())

      assert_received {:handled, "expand", _params}
    end

    test "raises Cap.UnmappedEvent for an event without a mapping" do
      socket = build_socket(current_user: "user-1")

      error =
        assert_raise UnmappedEvent, fn ->
          Hooks.__authorize_event__(Host, :current_user, ItemComponent, "rename", %{}, socket, handler())
        end

      assert error.event == "rename"
      assert error.message =~ ~s(No authorization mapping for event "rename")
      assert error.message =~ ~s("rename" => :skip)
      refute_received {:handled, _event, _params}
    end

    test "raises Cap.UnmappedEvent for an event mapped to no context at all" do
      socket = build_socket(current_user: "user-1")

      assert_raise UnmappedEvent, fn ->
        Hooks.__authorize_event__(Host, :current_user, ItemComponent, "nothing", %{}, socket, handler())
      end
    end

    test "raises when a mapping names a context without a function" do
      defmodule MissingContextComponent do
        @moduledoc false
        def authorize do
          %{event_context: %{default: fn _socket, _params -> nil end}, event_mappings: %{"save" => %{item: ~CAP(write)}}}
        end
      end

      assert_raise ArgumentError, ~r/Missing event_context function with key :item/, fn ->
        Hooks.__authorize_event__(Host, :current_user, MissingContextComponent, "save", %{}, build_socket(), handler())
      end
    end

    test "raises naming every required key authorize/0 left out" do
      defmodule NoKeysComponent do
        @moduledoc false
        def authorize, do: %{}
      end

      assert_raise ArgumentError,
                   ~r/Missing required authorization config keys :event_mappings, :event_context in #{inspect(NoKeysComponent)}/,
                   fn ->
                     Hooks.__authorize_event__(
                       Host,
                       :current_user,
                       NoKeysComponent,
                       "save",
                       %{},
                       build_socket(),
                       handler()
                     )
                   end
    end
  end

  describe "principal" do
    test "is the principal_assign of the component's socket, not the host's principal/1" do
      test_pid = self()

      hold(fn _context, principal ->
        send(test_pid, {:principal, principal})
        ~CAP(read)
      end)

      socket = build_socket(current_user: "from-assign", host_principal: "from-host")

      Hooks.__authorize_event__(Host, :current_user, ItemComponent, "view", %{}, socket, handler())
      assert_received {:principal, "from-assign"}

      Hooks.__authorize_event__(
        Host,
        :current_user,
        ItemComponent,
        "view",
        %{},
        build_socket(host_principal: "x"),
        handler()
      )

      assert_received {:principal, nil}
    end

    test "is the host's principal/1 without a principal_assign" do
      test_pid = self()

      hold(fn _context, principal ->
        send(test_pid, {:principal, principal})
        ~CAP(read)
      end)

      socket = build_socket(current_user: "from-assign", host_principal: "from-host")

      Hooks.__authorize_event__(Host, nil, ItemComponent, "view", %{}, socket, handler())
      assert_received {:principal, "from-host"}
    end
  end

  describe "the handle_event/3 wrapper" do
    test "checks an event before the component's own clause runs" do
      hold(fn _context, _principal -> ~CAP(read) end)
      socket = build_socket(current_user: "user-1")

      assert {:noreply, %{assigns: %{ran: "view"}}} = ItemComponent.handle_event("view", %{}, socket)

      assert {:noreply, denied} = ItemComponent.handle_event("delete", %{"id" => "item-1"}, socket)
      refute Map.has_key?(denied.assigns, :ran)
      assert denied.assigns.flash == %{"error" => @event_denied_flash}

      assert {:noreply, %{assigns: %{ran: "expand"}}} = ItemComponent.handle_event("expand", %{}, socket)

      assert_raise UnmappedEvent, fn -> ItemComponent.handle_event("rename", %{}, socket) end
    end

    test "leaves a component without authorize/0 as it is" do
      defmodule OpenComponent do
        @moduledoc false
        use Component

        @impl Phoenix.LiveComponent
        def handle_event(event, _params, socket), do: {:noreply, Phoenix.Component.assign(socket, :ran, event)}
      end

      assert {:noreply, %{assigns: %{ran: "anything"}}} = OpenComponent.handle_event("anything", %{}, build_socket())
      # Not authorized, so its parent need not pass the principal.
      assert {:ok, %{assigns: %{label: "x"}}} = OpenComponent.update(%{label: "x"}, build_socket())
    end

    test "evaluates a host given as an expression on each event" do
      defmodule QuotedHostComponent do
        @moduledoc false
        use Phoenix.LiveComponent

        import Cap.LiveComponent.HooksTest.Registry, only: [sigil_CAP: 2]

        @before_compile Cap.LiveComponent.HooksTest.QuotedHost

        def authorize do
          %{
            event_context: %{default: fn _socket, _params -> nil end},
            event_mappings: %{"save" => %{default: ~CAP(write)}}
          }
        end

        @impl Phoenix.LiveComponent
        def handle_event("save", _params, socket), do: {:noreply, Phoenix.Component.assign(socket, :ran, "save")}
      end

      socket = build_socket(current_user: "user-1")

      hold(fn _context, "user-1" -> ~CAP(write) end)
      assert {:noreply, %{assigns: %{ran: "save"}}} = QuotedHostComponent.handle_event("save", %{}, socket)

      hold(fn _context, "user-1" -> [] end)
      assert {:noreply, denied} = QuotedHostComponent.handle_event("save", %{}, socket)
      refute Map.has_key?(denied.assigns, :ran)
    end
  end

  describe "update/2 with a principal_assign" do
    test "raises for an authorized component whose parent did not pass the principal" do
      assert_raise ArgumentError, ~r/\[#{inspect(ItemComponent)}\] current_user missing/, fn ->
        ItemComponent.update(%{id: "item"}, build_socket())
      end
    end

    test "accepts the principal, an explicit nil included, and partial updates once it is there" do
      assert {:ok, mounted} = ItemComponent.update(%{id: "item", current_user: "user-1"}, build_socket())
      assert mounted.assigns.current_user == "user-1"

      assert {:ok, visitor} = ItemComponent.update(%{id: "item", current_user: nil}, build_socket())
      assert visitor.assigns.current_user == nil

      # a send_update/2 carries only the changed assigns
      assert {:ok, updated} = ItemComponent.update(%{label: "renamed"}, mounted)
      assert updated.assigns.label == "renamed"
      assert updated.assigns.current_user == "user-1"
    end

    test "keeps the principal on the socket when the component copies assigns selectively" do
      defmodule SelectiveComponent do
        @moduledoc false
        use Component

        @impl Cap.LiveComponent
        def authorize, do: %{event_context: %{default: fn _socket, _params -> nil end}, event_mappings: %{}}

        @impl Phoenix.LiveComponent
        def update(assigns, socket), do: {:ok, Phoenix.Component.assign(socket, :label, assigns.label)}
      end

      assert {:ok, updated} = SelectiveComponent.update(%{label: "x", current_user: "user-1"}, build_socket())
      assert updated.assigns.current_user == "user-1"
      assert updated.assigns.label == "x"
      refute Map.has_key?(updated.assigns, :id)
    end

    test "keeps the principal on every socket of an update_many/1" do
      defmodule BatchComponent do
        @moduledoc false
        use Component

        @impl Cap.LiveComponent
        def authorize, do: %{event_context: %{default: fn _socket, _params -> nil end}, event_mappings: %{}}

        @impl Phoenix.LiveComponent
        def update_many(assigns_sockets) do
          Enum.map(assigns_sockets, fn {assigns, socket} -> Phoenix.Component.assign(socket, :label, assigns.label) end)
        end
      end

      assert [first, second] =
               BatchComponent.update_many([
                 {%{label: "a", current_user: "user-1"}, build_socket()},
                 {%{label: "b", current_user: "user-2"}, build_socket()}
               ])

      assert {first.assigns.label, first.assigns.current_user} == {"a", "user-1"}
      assert {second.assigns.label, second.assigns.current_user} == {"b", "user-2"}

      assert_raise ArgumentError, ~r/current_user missing/, fn ->
        BatchComponent.update_many([{%{label: "a"}, build_socket()}])
      end
    end

    test "does not raise with validate_principal: false" do
      defmodule LenientComponent do
        @moduledoc false
        use Component, validate_principal: false

        @impl Cap.LiveComponent
        def authorize, do: %{event_context: %{default: fn _socket, _params -> nil end}, event_mappings: %{}}
      end

      assert {:ok, updated} = LenientComponent.update(%{label: "x"}, build_socket())
      assert updated.assigns.label == "x"
    end

    test "leaves update/2 alone without a principal_assign" do
      defmodule HostPrincipalComponent do
        @moduledoc false
        use Component, principal_assign: nil

        @impl Cap.LiveComponent
        def authorize, do: %{event_context: %{default: fn _socket, _params -> nil end}, event_mappings: %{}}
      end

      refute function_exported?(HostPrincipalComponent, :update, 2)
    end
  end

  describe "telemetry" do
    setup do
      test_pid = self()
      handler_id = {__MODULE__, make_ref()}

      :telemetry.attach_many(
        handler_id,
        [[:cap, :authorize, :allow], [:cap, :authorize, :deny]],
        fn [:cap, :authorize, decision], _measurements, metadata, _config ->
          # Telemetry is global: only this test's own decisions count.
          if self() == test_pid, do: send(test_pid, {:decision, decision, metadata})
        end,
        nil
      )

      on_exit(fn -> :telemetry.detach(handler_id) end)
    end

    test "reports an allowed event with what the principal holds" do
      hold(fn _context, _principal -> ~CAP(read) end)
      socket = build_socket(current_user: "user-1")

      Hooks.__authorize_event__(Host, :current_user, ItemComponent, "view", %{}, socket, handler())

      assert_received {:decision, :allow, metadata}

      assert metadata == %{
               kind: :component_event,
               module: ItemComponent,
               view: ParentLive,
               event: "view",
               capabilities: %{default: ~CAP(read)},
               principal: "user-1"
             }
    end

    test "reports a denied event" do
      hold(fn _context, _principal -> [] end)
      socket = build_socket(current_user: "user-1")

      Hooks.__authorize_event__(Host, :current_user, ItemComponent, "view", %{}, socket, handler())

      assert_received {:decision, :deny, metadata}

      assert metadata == %{
               kind: :component_event,
               module: ItemComponent,
               view: ParentLive,
               event: "view",
               principal: "user-1"
             }
    end

    test "reports nothing for a skipped event" do
      Hooks.__authorize_event__(Host, :current_user, ItemComponent, "expand", %{}, build_socket(), handler())

      refute_received {:decision, _decision, _metadata}
    end
  end

  describe "compile-time validation" do
    test "needs the host" do
      assert_raise ArgumentError, ~r/use Cap.LiveComponent needs the application's Cap.Host module/, fn ->
        defmodule NoHostComponent do
          @moduledoc false
          use Phoenix.LiveComponent
          use Cap.LiveComponent
        end
      end
    end

    test "fails an event the component handles and event_mappings does not name" do
      assert_raise ArgumentError,
                   ~r/No authorization mapping for event "rename" in #{inspect(__MODULE__)}.UnmappedComponent/,
                   fn ->
                     defmodule UnmappedComponent do
                       @moduledoc false
                       use Component

                       @impl Cap.LiveComponent
                       def authorize do
                         %{event_context: %{default: fn _socket, _params -> nil end}, event_mappings: %{"save" => :skip}}
                       end

                       @impl Phoenix.LiveComponent
                       def handle_event("save", _params, socket), do: {:noreply, socket}
                       def handle_event("rename", _params, socket), do: {:noreply, socket}
                     end
                   end
    end

    test "fails a handle_event/3 clause that does not match on the event name" do
      assert_raise ArgumentError, ~r/clauses that do not pattern match directly on the event name/, fn ->
        defmodule CatchAllComponent do
          @moduledoc false
          use Component

          @impl Cap.LiveComponent
          def authorize, do: %{event_context: %{default: fn _socket, _params -> nil end}, event_mappings: %{}}

          @impl Phoenix.LiveComponent
          def handle_event(_event, _params, socket), do: {:noreply, socket}
        end
      end
    end

    test "fails event_mappings without an event_context map" do
      assert_raise ArgumentError, ~r/Missing or invalid :event_context in/, fn ->
        defmodule NoContextComponent do
          @moduledoc false
          use Component

          @impl Cap.LiveComponent
          def authorize, do: %{event_mappings: %{"save" => %{default: ~CAP(write)}}}
        end
      end
    end

    test "fails a mapping that names a context without a function" do
      assert_raise ArgumentError, ~r/Missing context function for :item in :event_context in/, fn ->
        defmodule UnknownContextComponent do
          @moduledoc false
          use Component

          @impl Cap.LiveComponent
          def authorize do
            %{
              event_context: %{default: fn _socket, _params -> nil end},
              event_mappings: %{"save" => %{item: ~CAP(write)}}
            }
          end
        end
      end
    end

    test "fails a capability written without ~CAP" do
      assert_raise ArgumentError, ~r/Invalid bare capability :write in context :default of "save" in/, fn ->
        defmodule BareCapabilityComponent do
          @moduledoc false
          use Component

          @impl Cap.LiveComponent
          def authorize do
            %{
              event_context: %{default: fn _socket, _params -> nil end},
              event_mappings: %{"save" => %{default: [:write]}}
            }
          end
        end
      end
    end
  end
end
