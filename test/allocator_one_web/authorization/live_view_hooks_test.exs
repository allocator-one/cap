defmodule AllocatorOneWeb.Authorization.LiveViewHooksTest do
  @moduledoc false
  # What the application adds to `Cap.LiveView.Hooks`: how its host answers a
  # denied page and a denied event, the denial log and Sentry context its
  # telemetry handler writes, its router in compile-time validation, and its
  # principal. The hooks' own behaviour is tested in
  # `test/cap/live_view/hooks_test.exs`.
  #
  # Adapter boundary: asserts the hooks' calls into a swapped global capabilities adapter.
  use AllocatorOne.DataCase, async: false

  import AllocatorOne.AccountsFixtures, only: [scope_fixture: 1]
  import AllocatorOne.Authorization.Cap, only: [sigil_CAP: 2]
  import ExUnit.CaptureLog
  import Mox

  alias AllocatorOne.Accounts.Scope
  alias AllocatorOne.Accounts.User
  alias AllocatorOne.Authorization.Capabilities.Mock, as: CapabilitiesMock
  alias AllocatorOneWeb.Authorization.LiveViewHooks
  alias Phoenix.LiveView.Socket

  setup do
    Application.put_env(:allocator_one, :authorization_capabilities_adapter, CapabilitiesMock)

    on_exit(fn ->
      Application.delete_env(:allocator_one, :authorization_capabilities_adapter)
    end)
  end

  # Flash messages
  @access_denied_flash "You are not authorized to access this page"
  @event_denied_flash "You are not authorized to perform this action"

  # Test helpers

  defp build_socket(assigns) do
    lifecycle = %Phoenix.LiveView.Lifecycle{}
    private = %{lifecycle: lifecycle, conn_session: %{}, live_temp: %{}}
    socket = %Socket{view: TestLiveView, router: AllocatorOneWeb.Router}
    live_action = Keyword.get(assigns, :live_action)
    host_uri = URI.parse("http://localhost:4000")
    socket = Phoenix.LiveView.Utils.configure_socket(socket, private, live_action, %{}, host_uri)

    assigns
    |> Keyword.delete(:live_action)
    |> Enum.reduce(socket, fn {key, value}, acc ->
      Phoenix.Component.assign(acc, key, value)
    end)
  end

  defp simulate_handle_event(socket, event, params) do
    lifecycle = socket.private[:lifecycle]
    hooks = lifecycle.handle_event || []
    hook = Enum.find(hooks, fn %{id: id} -> id == :authorization_handle_event end)

    case hook do
      nil -> {:cont, socket}
      %{function: fun} -> fun.(event, params, socket)
    end
  end

  describe "fixtures" do
    defmodule LiveViewWithAuthorize do
      @moduledoc false

      use AllocatorOneWeb, :live_view

      @impl true
      def authorize do
        %{
          redirect_path: "/",
          live_action_context: %{
            default: fn _socket, _live_action, _params -> %{} end
          },
          live_action_mappings: %{
            index: %{default: ~CAP(read_items)}
          }
        }
      end
    end
  end

  describe "a denied page" do
    defmodule SimpleActionLiveView do
      use AllocatorOneWeb, :live_view

      @impl true
      def authorize do
        %{
          redirect_path: "/",
          live_action_context: %{
            default: fn _socket, _live_action, _params -> %{} end
          },
          live_action_mappings: %{
            index: %{default: ~CAP(read_items)},
            new: %{default: ~CAP(write_items)}
          }
        }
      end
    end

    @tag capture_log: true
    test "denies access when user lacks required capabilities" do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %User{id: "user-1"}, live_action: :new]
        |> build_socket()
        |> Map.put(:view, SimpleActionLiveView)

      assert {:halt, denied_socket} = LiveViewHooks.on_mount(:default, %{}, %{}, socket)
      assert denied_socket.redirected == {:redirect, %{to: "/", status: 302}}
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :error) == @access_denied_flash
    end

    @tag capture_log: true
    test "denies access for unauthenticated users (nil user)" do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, %Scope{kind: :anonymous} ->
        []
      end)

      socket =
        [current_user: nil, live_action: :index]
        |> build_socket()
        |> Map.put(:view, SimpleActionLiveView)

      assert {:halt, denied_socket} = LiveViewHooks.on_mount(:default, %{}, %{}, socket)
      assert denied_socket.redirected == {:redirect, %{to: "/", status: 302}}
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :error) == @access_denied_flash
    end
  end

  describe "a denied event" do
    defmodule CompleteLiveViewExample do
      @moduledoc false
      use AllocatorOneWeb, :live_view

      @impl true
      def authorize do
        %{
          redirect_path: "/unauthorized",
          live_action_context: %{
            item: &live_action_context/3
          },
          live_action_mappings: %{
            index: %{item: ~CAP(read_items)},
            new: %{item: ~CAP(write_items)},
            show: %{item: ~CAP(read_items)},
            edit: %{item: ~CAP(write_items)}
          },
          event_context: %{
            item: &event_context/2
          },
          event_mappings: %{
            "delete" => %{item: ~CAP(write_items)},
            "archive" => %{item: ~CAP(write_items)}
          }
        }
      end

      defp live_action_context(_socket, live_action, params) when live_action in [:show, :edit] do
        %{id: params["id"], owner_id: "owner-1", public: false}
      end

      defp live_action_context(_socket, _live_action, _params), do: %{}

      defp event_context(_socket, params) do
        %{id: params["item_id"], owner_id: "owner-1", public: false}
      end
    end

    test "non-owner cannot delete item" do
      expect(CapabilitiesMock, :get_user_capabilities, 2, fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_scope: scope_fixture(%User{id: "other-user"}), live_action: :show]
        |> build_socket()
        |> Map.put(:view, CompleteLiveViewExample)

      {:cont, socket} = LiveViewHooks.on_mount(:default, %{"id" => "item-123"}, %{}, socket)

      log =
        capture_log(fn ->
          assert {:halt, denied_socket} = simulate_handle_event(socket, "delete", %{"item_id" => "item-123"})
          assert Phoenix.Flash.get(denied_socket.assigns.flash, :error) == @event_denied_flash
        end)

      assert log =~ "Authorization denied for event"
      assert log =~ "denied_module="
      assert log =~ "user_id=other-user"
    end
  end

  describe "a denied page, logged" do
    test "names the LiveView, the live action and the user" do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user -> [] end)

      socket =
        [current_user: %User{id: "user-1"}, live_action: :new]
        |> build_socket()
        |> Map.put(:view, __MODULE__.SimpleActionLiveView)

      log = capture_log(fn -> assert {:halt, _socket} = LiveViewHooks.on_mount(:default, %{}, %{}, socket) end)

      assert log =~ "Authorization denied for page access"
      assert log =~ "denied_live_action=new"
      assert log =~ "denied_module="
      assert log =~ "user_id=user-1"
    end
  end

  describe "Sentry context" do
    test "an allowed page records the capabilities the user holds, an allowed event does not replace them" do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user -> ~CAP(read_items) end)

      socket =
        [current_user: %User{id: "owner-1"}, live_action: :show]
        |> build_socket()
        |> Map.put(:view, __MODULE__.CompleteLiveViewExample)

      assert {:cont, socket} = LiveViewHooks.on_mount(:default, %{"id" => "item-123"}, %{}, socket)
      assert %{extra: %{capabilities: [:read_items]}} = Sentry.Context.get_all()

      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user -> ~CAP(read_items write_items) end)

      assert {:cont, _socket} = simulate_handle_event(socket, "delete", %{"item_id" => "item-123"})
      assert %{extra: %{capabilities: [:read_items]}} = Sentry.Context.get_all()
    end
  end

  describe "compile-time validation" do
    test "validates live action mappings against live actions in route table" do
      Application.put_env(:allocator_one, :test_authorization_router, Module.concat(__MODULE__, "TestRouter"))

      on_exit(fn ->
        Application.delete_env(:allocator_one, :test_authorization_router)
      end)

      view_module = Module.concat(__MODULE__, "TestView2")

      msg =
        ~r/No required capabilities defined for live_action nil in AllocatorOneWeb.Authorization.LiveViewHooksTest.TestView2/

      assert_raise ArgumentError, msg, fn ->
        defmodule TestRouter do
          use AllocatorOneWeb, :router

          live "/", view_module
        end

        defmodule TestView2 do
          @moduledoc false
          use AllocatorOneWeb, :live_view

          @impl true
          def authorize do
            %{redirect_path: "/"}
          end
        end
      end
    end
  end

  describe "principal" do
    test "hands the socket's current_scope to the capabilities adapter" do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, %Scope{user: %User{id: "user-1"}} ->
        ~CAP(read_items)
      end)

      socket =
        [current_scope: scope_fixture(%User{id: "user-1"}), live_action: :index]
        |> build_socket()
        |> Map.put(:view, __MODULE__.LiveViewWithAuthorize)

      assert {:cont, _socket} = LiveViewHooks.on_mount(:default, %{}, %{}, socket)
    end

    test "falls back to current_user while a socket has no current_scope assign" do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, %Scope{user: %User{id: "user-1"}} ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %User{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, __MODULE__.LiveViewWithAuthorize)

      assert {:cont, _socket} = LiveViewHooks.on_mount(:default, %{}, %{}, socket)
    end

    test "an explicit nil current_scope is a visitor even when current_user is assigned" do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, %Scope{kind: :anonymous} -> ~CAP(read_items) end)

      socket =
        [current_scope: nil, current_user: %User{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, __MODULE__.LiveViewWithAuthorize)

      assert {:cont, _socket} = LiveViewHooks.on_mount(:default, %{}, %{}, socket)
    end
  end
end
