defmodule Cap.LiveView.HooksTest.Registry do
  @moduledoc false
  use Cap.Registry,
    capabilities: [:read, :write, :read_items, :write_items, :manage_organizations, :read_organizations, :system_admin]
end

defmodule Cap.LiveView.HooksTest.Host do
  @moduledoc false
  use Cap.Host

  @impl Cap.Host
  def principal(%{assigns: assigns}), do: assigns[:current_user]

  # What the principal holds is whatever the test said with `hold/1`, kept in
  # the test process: the hooks run there.
  @impl Cap.Host
  def capabilities(context, principal), do: Process.get(__MODULE__).(context, principal)
end

defmodule Cap.LiveView.HooksTest.LiveView do
  @moduledoc false
  defmacro __using__(_opts) do
    quote do
      use Phoenix.LiveView
      use Cap.LiveView, host: Cap.LiveView.HooksTest.Host, router: false

      import Cap.LiveView.HooksTest.Registry, only: [sigil_CAP: 2]
    end
  end
end

defmodule Cap.LiveView.HooksTest do
  use ExUnit.Case, async: true

  import Cap.LiveView.HooksTest.Registry, only: [sigil_CAP: 2]

  alias Cap.LiveView.Hooks
  alias Cap.LiveView.HooksTest.Host
  alias Cap.LiveView.HooksTest.LiveView
  alias Cap.UnmappedEvent
  alias Phoenix.LiveView.Socket
  alias Phoenix.Socket.Broadcast

  defmodule TestResource do
    @moduledoc false
    defstruct [:id, :owner_id, :public]
  end

  # Flash messages
  @access_denied_flash "You are not authorized to access this page"
  @event_denied_flash "You are not authorized to perform this action"

  defp hold(capabilities_fn), do: Process.put(Host, capabilities_fn)

  defp build_socket(assigns \\ []) do
    lifecycle = %Phoenix.LiveView.Lifecycle{}
    private = %{lifecycle: lifecycle, conn_session: %{}, live_temp: %{}}
    # Any router: LiveView only attaches a handle_params hook to a routed view.
    socket = %Socket{view: TestLiveView, router: __MODULE__.Router}
    live_action = Keyword.get(assigns, :live_action)
    host_uri = URI.parse("http://localhost:4000")
    socket = Phoenix.LiveView.Utils.configure_socket(socket, private, live_action, %{}, host_uri)

    assigns
    |> Keyword.delete(:live_action)
    |> Enum.reduce(socket, fn {key, value}, acc ->
      Phoenix.Component.assign(acc, key, value)
    end)
  end

  defp simulate_handle_params(socket, params, uri \\ "http://example.com") do
    lifecycle = socket.private[:lifecycle]
    hooks = lifecycle.handle_params || []
    hook = Enum.find(hooks, fn %{id: id} -> id == :authorization_handle_params end)

    case hook do
      nil -> raise "no :authorization_handle_params hook is attached"
      %{function: fun} -> fun.(params, uri, socket)
    end
  end

  defp simulate_handle_event(socket, event, params) do
    lifecycle = socket.private[:lifecycle]
    hooks = lifecycle.handle_event || []
    hook = Enum.find(hooks, fn %{id: id} -> id == :authorization_handle_event end)

    case hook do
      nil -> raise "no :authorization_handle_event hook is attached"
      %{function: fun} -> fun.(event, params, socket)
    end
  end

  defp simulate_handle_info(socket, msg) do
    lifecycle = socket.private[:lifecycle]
    hooks = lifecycle.handle_info || []
    hook = Enum.find(hooks, fn %{id: id} -> id == :authorization_handle_info end)

    case hook do
      nil -> raise "no :authorization_handle_info hook is attached"
      %{function: fun} -> fun.(msg, socket)
    end
  end

  describe "on_mount/4 when LiveView does not define authorize/0" do
    defmodule LiveViewWithoutAuthorize do
      @moduledoc false
    end

    test "continues without attaching hooks" do
      socket = build_socket()
      socket = %{socket | view: LiveViewWithoutAuthorize}

      assert {:cont, returned_socket} = Hooks.on_mount(Host, %{}, %{}, socket)

      assert returned_socket.private.lifecycle.handle_params == []
      assert returned_socket.private.lifecycle.handle_event == []
      assert returned_socket.private.lifecycle.handle_info == []
    end
  end

  describe "on_mount/4 when LiveView defines authorize/0" do
    defmodule LiveViewWithAuthorize do
      @moduledoc false

      use LiveView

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

    test "attaches handle_params hook when live_action_mappings is present" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket = build_socket(current_user: %{id: "user-1"}, live_action: :index)
      socket = %{socket | view: LiveViewWithAuthorize}

      assert {:cont, returned_socket} = Hooks.on_mount(Host, %{}, %{}, socket)

      hooks = returned_socket.private.lifecycle.handle_params
      assert length(hooks) == 1
      assert %{id: id} = hd(hooks)
      assert id == :authorization_handle_params
    end

    # Phoenix raises on a `:handle_params` hook in a LiveView nested with
    # `live_render/3`, which never receives params: the mount check is its only one.
    @tag capture_log: true
    test "checks a nested LiveView on mount without attaching a handle_params hook" do
      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.merge(%{view: LiveViewWithAuthorize, parent_pid: self()})

      hold(fn _context, _user -> [] end)
      assert {:halt, %{redirected: {:redirect, _to}}} = Hooks.on_mount(Host, %{}, %{}, socket)

      hold(fn _context, _user -> ~CAP(read_items) end)
      assert {:cont, returned_socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert returned_socket.private.lifecycle.handle_params == []
      assert [%{id: :authorization_handle_event}] = returned_socket.private.lifecycle.handle_event
    end
  end

  describe "live_action_mappings with capabilities" do
    defmodule SimpleActionLiveView do
      use LiveView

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

    test "allows access when user has required capabilities" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, SimpleActionLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert {:cont, _socket} = simulate_handle_params(socket, %{})
    end

    @tag capture_log: true
    test "denies access when user lacks required capabilities" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :new]
        |> build_socket()
        |> Map.put(:view, SimpleActionLiveView)

      assert {:halt, denied_socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert denied_socket.redirected == {:redirect, %{to: "/", status: 302}}
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :error) == @access_denied_flash
    end

    @tag capture_log: true
    test "denies access for unauthenticated users (nil user)" do
      hold(fn _context, nil ->
        []
      end)

      socket =
        [current_user: nil, live_action: :index]
        |> build_socket()
        |> Map.put(:view, SimpleActionLiveView)

      assert {:halt, denied_socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert denied_socket.redirected == {:redirect, %{to: "/", status: 302}}
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :error) == @access_denied_flash
    end

    test "raises error when live_action is not in mappings" do
      socket =
        [current_user: %{id: "user-1"}, live_action: :edit]
        |> build_socket()
        |> Map.put(:view, SimpleActionLiveView)

      expected_error = """
      No required capabilities defined for live_action :edit in Cap.LiveView.HooksTest.SimpleActionLiveView.

      Existing mappings: :index, :new

      To fix this, add a mapping in your authorize/0 callback:

          live_action_mappings: %{
            edit: %{default: ~CAP(required_capability)},  # Capability check
            edit: :skip                                   # To skip authorization
          }
      """

      assert_raise ArgumentError, expected_error, fn ->
        Hooks.on_mount(Host, %{}, %{}, socket)
      end
    end

    defmodule SkipLiveActionLiveView do
      use LiveView

      @impl true
      def authorize do
        %{
          redirect_path: "/",
          live_action_context: %{
            default: fn _socket, _live_action, _params -> %{} end
          },
          live_action_mappings: %{
            index: %{default: ~CAP(read_items)},
            admin: :skip
          }
        }
      end
    end

    test "skips authorization when live_action mapping is :skip" do
      # No expect needed - :skip bypasses capability check
      socket =
        [current_user: %{id: "user-1"}, live_action: :admin]
        |> build_socket()
        |> Map.put(:view, SkipLiveActionLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert {:cont, _socket} = simulate_handle_params(socket, %{})
    end
  end

  describe "live_action_mappings with context assignment" do
    defmodule ContextAssignLiveView do
      use LiveView

      alias Cap.LiveView.HooksTest.TestResource

      @impl true
      def authorize do
        %{
          redirect_path: "/",
          live_action_context: %{
            resource: &live_action_context/3
          },
          live_action_mappings: %{
            show: %{resource: ~CAP(read_items)},
            edit: %{resource: ~CAP(write_items)}
          }
        }
      end

      defp live_action_context(_socket, _live_action, params) do
        %TestResource{id: params["id"], owner_id: "user-123", public: false}
      end
    end

    test "assigns context value to socket when authorized" do
      hold(fn %TestResource{id: _id}, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-123"}, live_action: :show]
        |> build_socket()
        |> Map.put(:view, ContextAssignLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{"id" => "resource-1"}, %{}, socket)

      assert socket.assigns.authz[:resource]
      assert socket.assigns.authz[:resource].id == "resource-1"

      assert {:cont, updated_socket} = simulate_handle_params(socket, %{"id" => "resource-1"})

      assert updated_socket.assigns.authz[:resource]
      assert updated_socket.assigns.authz[:resource].id == "resource-1"
    end

    @tag capture_log: true
    test "denies access when user lacks capabilities for resource" do
      hold(fn %TestResource{}, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "other-user"}, live_action: :edit]
        |> build_socket()
        |> Map.put(:view, ContextAssignLiveView)

      assert {:halt, denied_socket} = Hooks.on_mount(Host, %{"id" => "resource-1"}, %{}, socket)
      assert denied_socket.redirected == {:redirect, %{to: "/", status: 302}}
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :error) == @access_denied_flash
    end
  end

  describe "event_mappings with capabilities" do
    defmodule EventSimpleActionLiveView do
      use LiveView

      @impl true
      def authorize do
        %{
          redirect_path: "/",
          event_context: %{
            default: fn _socket, _params -> %{} end
          },
          event_mappings: %{
            "create" => %{default: ~CAP(write_items)},
            "view" => %{default: ~CAP(read_items)}
          }
        }
      end
    end

    test "allows event when user has required capabilities" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, EventSimpleActionLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)

      assert {:cont, _socket} = simulate_handle_event(socket, "view", %{})
    end

    @tag capture_log: true
    test "denies event when user lacks required capabilities" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, EventSimpleActionLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)

      assert {:halt, denied_socket} = simulate_handle_event(socket, "create", %{})
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :error) == @event_denied_flash
    end

    test "raises error when event is not in mappings" do
      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, EventSimpleActionLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)

      expected_error = """
      No authorization mapping for event "update" in Cap.LiveView.HooksTest.EventSimpleActionLiveView.

      Existing mappings: "create", "view"

      To fix this, add a mapping in your authorize/0 callback:

          event_mappings: %{
            "update" => %{default: ~CAP(required_capability)},   # Capability check
            # or
            "update" => :skip                                    # To skip authorization
          }
      """

      error =
        assert_raise UnmappedEvent, expected_error, fn ->
          simulate_handle_event(socket, "update", %{})
        end

      assert %{module: EventSimpleActionLiveView, event: "update"} = error
    end

    defmodule SkipEventLiveView do
      use LiveView

      @impl true
      def authorize do
        %{
          redirect_path: "/",
          event_context: %{
            default: fn _socket, _params -> %{} end
          },
          event_mappings: %{
            "create" => %{default: ~CAP(write_items)},
            "debug" => :skip
          }
        }
      end
    end

    test "skips authorization when event mapping is :skip" do
      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, SkipEventLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert {:cont, _socket} = simulate_handle_event(socket, "debug", %{})
    end
  end

  describe "event_mappings with context" do
    defmodule EventResourceLiveView do
      use LiveView

      alias Cap.LiveView.HooksTest.TestResource

      @impl true
      def authorize do
        %{
          redirect_path: "/",
          event_context: %{
            resource: &event_context/2
          },
          event_mappings: %{
            "delete" => %{resource: ~CAP(write_items)}
          }
        }
      end

      defp event_context(_socket, params) do
        %TestResource{id: params["id"], owner_id: "user-123", public: false}
      end
    end

    test "passes context to capabilities check" do
      hold(fn %TestResource{owner_id: "user-123"}, _user ->
        ~CAP(write_items)
      end)

      socket =
        [current_user: %{id: "user-123"}, live_action: :show]
        |> build_socket()
        |> Map.put(:view, EventResourceLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)

      assert {:cont, _socket} = simulate_handle_event(socket, "delete", %{"id" => "resource-1"})
    end

    @tag capture_log: true
    test "denies event when user lacks capabilities for resource" do
      hold(fn %TestResource{}, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "other-user"}, live_action: :show]
        |> build_socket()
        |> Map.put(:view, EventResourceLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)

      assert {:halt, denied_socket} = simulate_handle_event(socket, "delete", %{"id" => "resource-1"})
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :error) == @event_denied_flash
    end
  end

  describe "redirect_path configuration" do
    defmodule CustomRedirectLiveView do
      use LiveView

      @impl true
      def authorize do
        %{
          redirect_path: "/custom/redirect",
          live_action_context: %{
            default: fn _socket, _live_action, _params -> %{} end
          },
          live_action_mappings: %{
            index: %{default: ~CAP(write_items)}
          }
        }
      end
    end

    @tag capture_log: true
    test "uses custom redirect_path when provided" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, CustomRedirectLiveView)

      assert {:halt, denied_socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert denied_socket.redirected == {:redirect, %{to: "/custom/redirect", status: 302}}
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :error) == @access_denied_flash
    end

    defmodule FunctionStringRedirectLiveView do
      use LiveView

      @impl true
      def authorize do
        %{
          redirect_path: fn _socket, _params -> "/fn-string/redirect" end,
          live_action_context: %{
            default: fn _socket, _live_action, _params -> %{} end
          },
          live_action_mappings: %{
            index: %{default: ~CAP(write_items)}
          }
        }
      end
    end

    @tag capture_log: true
    test "uses default flash when redirect_path function returns a bare string" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, FunctionStringRedirectLiveView)

      assert {:halt, denied_socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert denied_socket.redirected == {:redirect, %{to: "/fn-string/redirect", status: 302}}
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :error) == @access_denied_flash
    end
  end

  describe "redirect_path returning a {path, level, message} tuple" do
    defmodule TupleRedirectTwoArityLiveView do
      use LiveView

      @impl true
      def authorize do
        %{
          redirect_path: fn _socket, _params -> {"/custom/redirect", :error, "Custom denial message"} end,
          live_action_context: %{
            default: fn _socket, _live_action, _params -> %{} end
          },
          live_action_mappings: %{
            index: %{default: ~CAP(write_items)}
          }
        }
      end
    end

    defmodule TupleRedirectZeroArityLiveView do
      use LiveView

      @impl true
      def authorize do
        %{
          redirect_path: fn -> {"/zero-arity/redirect", :error, "Zero arity custom message"} end,
          live_action_context: %{
            default: fn _socket, _live_action, _params -> %{} end
          },
          live_action_mappings: %{
            index: %{default: ~CAP(write_items)}
          }
        }
      end
    end

    @tag capture_log: true
    test "uses custom flash message from 2-arity redirect_path tuple" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, TupleRedirectTwoArityLiveView)

      assert {:halt, denied_socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert denied_socket.redirected == {:redirect, %{to: "/custom/redirect", status: 302}}
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :error) == "Custom denial message"
    end

    @tag capture_log: true
    test "uses custom flash message from 0-arity redirect_path tuple" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, TupleRedirectZeroArityLiveView)

      assert {:halt, denied_socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert denied_socket.redirected == {:redirect, %{to: "/zero-arity/redirect", status: 302}}
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :error) == "Zero arity custom message"
    end

    defmodule ExternalTupleRedirectLiveView do
      use LiveView

      @impl true
      def authorize do
        %{
          redirect_path: fn _socket, _params ->
            {"https://example.com/external", :error, "External denial message"}
          end,
          live_action_context: %{
            default: fn _socket, _live_action, _params -> %{} end
          },
          live_action_mappings: %{
            index: %{default: ~CAP(write_items)}
          }
        }
      end
    end

    @tag capture_log: true
    test "uses custom flash message from external redirect_path tuple" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, ExternalTupleRedirectLiveView)

      assert {:halt, denied_socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert denied_socket.redirected == {:redirect, %{external: "https://example.com/external", status: 302}}
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :error) == "External denial message"
    end

    defmodule InfoLevelTupleRedirectLiveView do
      use LiveView

      @impl true
      def authorize do
        %{
          redirect_path: fn _socket, _params -> {"/info/redirect", :info, "Helpful guidance"} end,
          live_action_context: %{
            default: fn _socket, _live_action, _params -> %{} end
          },
          live_action_mappings: %{
            index: %{default: ~CAP(write_items)}
          }
        }
      end
    end

    @tag capture_log: true
    test "uses custom level and message from 3-tuple" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, InfoLevelTupleRedirectLiveView)

      assert {:halt, denied_socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert denied_socket.redirected == {:redirect, %{to: "/info/redirect", status: 302}}
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :info) == "Helpful guidance"
      refute Phoenix.Flash.get(denied_socket.assigns.flash, :error)
    end

    defmodule WarningLevelTupleRedirectLiveView do
      use LiveView

      @impl true
      def authorize do
        %{
          redirect_path: fn _socket, _params -> {"/warning/redirect", :warning, "Heads up"} end,
          live_action_context: %{
            default: fn _socket, _live_action, _params -> %{} end
          },
          live_action_mappings: %{
            index: %{default: ~CAP(write_items)}
          }
        }
      end
    end

    @tag capture_log: true
    test "accepts :warning level" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, WarningLevelTupleRedirectLiveView)

      assert {:halt, denied_socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert denied_socket.redirected == {:redirect, %{to: "/warning/redirect", status: 302}}
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :warning) == "Heads up"
    end

    defmodule SuccessLevelTupleRedirectLiveView do
      use LiveView

      @impl true
      def authorize do
        %{
          redirect_path: fn _socket, _params -> {"/success/redirect", :success, "All set"} end,
          live_action_context: %{
            default: fn _socket, _live_action, _params -> %{} end
          },
          live_action_mappings: %{
            index: %{default: ~CAP(write_items)}
          }
        }
      end
    end

    @tag capture_log: true
    test "accepts :success level" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, SuccessLevelTupleRedirectLiveView)

      assert {:halt, denied_socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert denied_socket.redirected == {:redirect, %{to: "/success/redirect", status: 302}}
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :success) == "All set"
    end

    defmodule MalformedTupleRedirectLiveView do
      use LiveView

      @impl true
      def authorize do
        %{
          redirect_path: fn _socket, _params -> {"/legacy/path", "no level"} end,
          live_action_context: %{
            default: fn _socket, _live_action, _params -> %{} end
          },
          live_action_mappings: %{
            index: %{default: ~CAP(write_items)}
          }
        }
      end
    end

    @tag capture_log: true
    test "raises ArgumentError on malformed redirect_path return value" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, MalformedTupleRedirectLiveView)

      assert_raise ArgumentError, ~r/Invalid redirect_path return value/, fn ->
        Hooks.on_mount(Host, %{}, %{}, socket)
      end
    end

    defmodule InvalidLevelTupleRedirectLiveView do
      use LiveView

      @impl true
      def authorize do
        %{
          redirect_path: fn _socket, _params -> {"/bad-level", :notice, "Custom message"} end,
          live_action_context: %{
            default: fn _socket, _live_action, _params -> %{} end
          },
          live_action_mappings: %{
            index: %{default: ~CAP(write_items)}
          }
        }
      end
    end

    @tag capture_log: true
    test "raises ArgumentError on unsupported flash level" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, InvalidLevelTupleRedirectLiveView)

      assert_raise ArgumentError, ~r/Invalid redirect_path return value/, fn ->
        Hooks.on_mount(Host, %{}, %{}, socket)
      end
    end
  end

  describe "redirect_path with zero-arity function" do
    defmodule ZeroArityRedirectLiveView do
      use LiveView

      @impl true
      def authorize do
        %{
          redirect_path: fn -> "/zero-arity/redirect" end,
          live_action_context: %{
            default: fn _socket, _live_action, _params -> %{} end
          },
          live_action_mappings: %{
            index: %{default: ~CAP(write_items)}
          }
        }
      end
    end

    @tag capture_log: true
    test "uses zero-arity function redirect_path when provided" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, ZeroArityRedirectLiveView)

      assert {:halt, denied_socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert denied_socket.redirected == {:redirect, %{to: "/zero-arity/redirect", status: 302}}
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :error) == @access_denied_flash
    end
  end

  describe "context assigns multiple keys to socket" do
    defmodule AssignMapLiveView do
      use LiveView

      @impl true
      def authorize do
        %{
          redirect_path: "/",
          live_action_context: %{
            my_thing: &live_action_context/3
          },
          live_action_mappings: %{
            show: %{my_thing: ~CAP(read_items)}
          }
        }
      end

      defp live_action_context(_socket, _live_action, params) do
        %{id: params["id"], extra_data: "some value"}
      end
    end

    test "assigns context value to socket" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :show]
        |> build_socket()
        |> Map.put(:view, AssignMapLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{"id" => "thing-123"}, %{}, socket)

      assert socket.assigns.authz[:my_thing]
      assert socket.assigns.authz[:my_thing].id == "thing-123"
      assert socket.assigns.authz[:my_thing].extra_data == "some value"

      {:cont, updated_socket} = simulate_handle_params(socket, %{"id" => "thing-123"})

      assert updated_socket.assigns.authz[:my_thing]
      assert updated_socket.assigns.authz[:my_thing].id == "thing-123"
      assert updated_socket.assigns.authz[:my_thing].extra_data == "some value"
    end
  end

  describe "live_action_mappings with multiple contexts" do
    defmodule MultipleContextsLiveView do
      use LiveView

      alias Cap.LiveView.HooksTest.TestResource

      @impl true
      def authorize do
        %{
          redirect_path: "/",
          live_action_context: %{
            resource: &resource_context/3,
            organization: &organization_context/3
          },
          live_action_mappings: %{
            edit: %{
              resource: ~CAP(write_items),
              organization: ~CAP(manage_organizations)
            }
          }
        }
      end

      defp resource_context(_socket, _live_action, params) do
        %TestResource{id: params["id"], owner_id: "user-123", public: false}
      end

      defp organization_context(_socket, _live_action, params) do
        %{id: params["org_id"], name: "Test Org"}
      end
    end

    test "allows access when user has all required capabilities across all contexts" do
      hold(fn context, _user ->
        case context do
          %TestResource{} -> ~CAP(write_items)
          %{name: "Test Org"} -> ~CAP(manage_organizations)
        end
      end)

      socket =
        [current_user: %{id: "user-123"}, live_action: :edit]
        |> build_socket()
        |> Map.put(:view, MultipleContextsLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{"id" => "resource-1", "org_id" => "org-1"}, %{}, socket)

      assert socket.assigns.authz[:resource]
      assert socket.assigns.authz[:resource].id == "resource-1"
      assert socket.assigns.authz[:organization]
      assert socket.assigns.authz[:organization].id == "org-1"

      {:cont, updated_socket} = simulate_handle_params(socket, %{"id" => "resource-1", "org_id" => "org-1"})

      assert updated_socket.assigns.authz[:resource]
      assert updated_socket.assigns.authz[:resource].id == "resource-1"
      assert updated_socket.assigns.authz[:organization]
      assert updated_socket.assigns.authz[:organization].id == "org-1"

      assert %{resource: resource_caps, organization: org_caps} = updated_socket.assigns[:current_capabilities]
      assert resource_caps == ~CAP(write_items)
      assert org_caps == ~CAP(manage_organizations)
    end

    @tag capture_log: true
    test "denies access when user lacks required capabilities in one context" do
      hold(fn context, _user ->
        case context do
          %TestResource{} -> ~CAP(write_items)
          %{name: "Test Org"} -> ~CAP(read_organizations)
        end
      end)

      socket =
        [current_user: %{id: "user-123"}, live_action: :edit]
        |> build_socket()
        |> Map.put(:view, MultipleContextsLiveView)

      assert {:halt, denied_socket} =
               Hooks.on_mount(Host, %{"id" => "resource-1", "org_id" => "org-1"}, %{}, socket)

      assert denied_socket.redirected == {:redirect, %{to: "/", status: 302}}
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :error) == @access_denied_flash
    end

    @tag capture_log: true
    test "denies access when user lacks required capabilities in first context" do
      hold(fn _context, _user ->
        []
      end)

      socket =
        [current_user: %{id: "user-456"}, live_action: :edit]
        |> build_socket()
        |> Map.put(:view, MultipleContextsLiveView)

      assert {:halt, denied_socket} =
               Hooks.on_mount(Host, %{"id" => "resource-1", "org_id" => "org-1"}, %{}, socket)

      assert denied_socket.redirected == {:redirect, %{to: "/", status: 302}}
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :error) == @access_denied_flash
    end
  end

  describe "complete authorization flow" do
    defmodule CompleteLiveViewExample do
      @moduledoc false
      use LiveView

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

    test "regular user can view index" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, CompleteLiveViewExample)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert {:cont, _socket} = simulate_handle_params(socket, %{})
    end

    @tag capture_log: true
    test "regular user cannot create new items" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :new]
        |> build_socket()
        |> Map.put(:view, CompleteLiveViewExample)

      assert {:halt, denied_socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert denied_socket.redirected == {:redirect, %{to: "/unauthorized", status: 302}}
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :error) == @access_denied_flash
    end

    test "owner can view their item" do
      hold(fn _context, _user ->
        ~CAP(read_items write_items)
      end)

      socket =
        [current_user: %{id: "owner-1"}, live_action: :show]
        |> build_socket()
        |> Map.put(:view, CompleteLiveViewExample)

      {:cont, socket} = Hooks.on_mount(Host, %{"id" => "item-123"}, %{}, socket)

      assert socket.assigns.authz[:item][:id] == "item-123"

      assert {:cont, updated_socket} = simulate_handle_params(socket, %{"id" => "item-123"})
      assert updated_socket.assigns.authz[:item][:id] == "item-123"
    end

    test "owner can delete their item" do
      hold(fn _context, _user ->
        ~CAP(read_items write_items)
      end)

      socket =
        [current_user: %{id: "owner-1"}, live_action: :show]
        |> build_socket()
        |> Map.put(:view, CompleteLiveViewExample)

      {:cont, socket} = Hooks.on_mount(Host, %{"id" => "item-123"}, %{}, socket)
      assert {:cont, _socket} = simulate_handle_event(socket, "delete", %{"item_id" => "item-123"})
    end

    @tag capture_log: true
    test "non-owner cannot delete item" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "other-user"}, live_action: :show]
        |> build_socket()
        |> Map.put(:view, CompleteLiveViewExample)

      {:cont, socket} = Hooks.on_mount(Host, %{"id" => "item-123"}, %{}, socket)

      assert {:halt, denied_socket} = simulate_handle_event(socket, "delete", %{"item_id" => "item-123"})
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :error) == @event_denied_flash
    end

    test "admin can do everything" do
      hold(fn _context, _user ->
        ~CAP(read_items write_items system_admin)
      end)

      socket =
        [current_user: %{id: "admin-1", is_admin: true}, live_action: :edit]
        |> build_socket()
        |> Map.put(:view, CompleteLiveViewExample)

      {:cont, socket} = Hooks.on_mount(Host, %{"id" => "item-123"}, %{}, socket)

      assert {:cont, _socket} = simulate_handle_params(socket, %{"id" => "item-123"})

      assert {:cont, _socket} = simulate_handle_event(socket, "delete", %{"item_id" => "item-123"})
    end
  end

  describe "info_mapping with capabilities" do
    defmodule InfoSimpleActionLiveView do
      use LiveView

      @impl true
      def authorize do
        %{
          redirect_path: "/",
          info_context: %{
            default: fn _socket, _msg -> %{} end
          },
          info_mapping: &info_mapping/1
        }
      end

      defp info_mapping({:read_notification, _data}), do: %{default: ~CAP(read_items)}
      defp info_mapping({:write_notification, _data}), do: %{default: ~CAP(write_items)}
      defp info_mapping(:skip_me), do: :skip
    end

    test "allows message when user has required capabilities" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, InfoSimpleActionLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert {:cont, _socket} = simulate_handle_info(socket, {:read_notification, %{id: 1}})
    end

    @tag capture_log: true
    test "denies message when user lacks required capabilities" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, InfoSimpleActionLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)

      assert {:halt, denied_socket} = simulate_handle_info(socket, {:write_notification, %{id: 1}})
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :error) == @event_denied_flash
    end

    @tag capture_log: true
    test "denies message for unauthenticated users (nil user)" do
      hold(fn _context, nil ->
        []
      end)

      socket =
        [current_user: nil, live_action: :index]
        |> build_socket()
        |> Map.put(:view, InfoSimpleActionLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)

      assert {:halt, denied_socket} = simulate_handle_info(socket, {:read_notification, %{id: 1}})
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :error) == @event_denied_flash
    end

    test "skips authorization when info_mapping returns :skip" do
      socket =
        [current_user: nil, live_action: :index]
        |> build_socket()
        |> Map.put(:view, InfoSimpleActionLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert {:cont, _socket} = simulate_handle_info(socket, :skip_me)
    end
  end

  describe "info_mapping with context" do
    defmodule InfoResourceLiveView do
      use LiveView

      alias Cap.LiveView.HooksTest.TestResource

      @impl true
      def authorize do
        %{
          redirect_path: "/",
          info_context: %{
            resource: &info_context/2
          },
          info_mapping: &info_mapping/1
        }
      end

      defp info_context(_socket, {_action, resource}), do: resource
      defp info_context(_socket, _msg), do: %{}

      defp info_mapping({:resource_updated, _resource}), do: %{resource: ~CAP(read_items)}
      defp info_mapping({:resource_deleted, _resource}), do: %{resource: ~CAP(write_items)}
      defp info_mapping(:skip_notification), do: :skip
    end

    test "allows message when user has capabilities for resource" do
      hold(fn %TestResource{owner_id: "user-123"}, _user ->
        ~CAP(read_items write_items)
      end)

      socket =
        [current_user: %{id: "user-123"}, live_action: :show]
        |> build_socket()
        |> Map.put(:view, InfoResourceLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)

      resource = %TestResource{id: "res-1", owner_id: "user-123", public: false}
      assert {:cont, _socket} = simulate_handle_info(socket, {:resource_updated, resource})
    end

    @tag capture_log: true
    test "denies message when user lacks capabilities for resource" do
      hold(fn %TestResource{}, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "other-user"}, live_action: :show]
        |> build_socket()
        |> Map.put(:view, InfoResourceLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)

      resource = %TestResource{id: "res-1", owner_id: "user-123", public: false}
      assert {:halt, denied_socket} = simulate_handle_info(socket, {:resource_deleted, resource})
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :error) == @event_denied_flash
    end

    test "admin can access any resource" do
      hold(fn %TestResource{}, _user ->
        ~CAP(read_items write_items system_admin)
      end)

      socket =
        [current_user: %{id: "admin-1", is_admin: true}, live_action: :show]
        |> build_socket()
        |> Map.put(:view, InfoResourceLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)

      resource = %TestResource{id: "res-1", owner_id: "someone-else", public: false}
      assert {:cont, _socket} = simulate_handle_info(socket, {:resource_deleted, resource})
    end
  end

  describe "info_mapping missing clause error" do
    defmodule InfoMissingClauseLiveView do
      use LiveView

      @impl true
      def authorize do
        %{
          redirect_path: "/",
          info_context: %{
            default: fn _socket, _msg -> %{} end
          },
          info_mapping: &info_mapping/1
        }
      end

      # Intentionally no catch-all clause
      defp info_mapping({:known_message, _data}), do: %{default: ~CAP(read_items)}
    end

    test "raises helpful error when no clause matches message" do
      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, InfoMissingClauseLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)

      expected_error = """
      No info_mapping clause matches message {:unknown_message, %{id: 1}} in Cap.LiveView.HooksTest.InfoMissingClauseLiveView.

      Original error: no function clause matching in Cap.LiveView.HooksTest.InfoMissingClauseLiveView.info_mapping/1

      To fix this, add a matching clause in your info_mapping/1 function:

          defp info_mapping({:unknown_message, %{id: 1}}) do
            %{default: ~CAP(required_capability)}        # Context with required capabilities
            # or
            :skip                                        # To skip authorization
          end

      Map each message explicitly; a catch-all clause would skip authorization for
      every message the LiveView handles later.
      """

      assert_raise ArgumentError, expected_error, fn ->
        simulate_handle_info(socket, {:unknown_message, %{id: 1}})
      end
    end
  end

  describe "info_mapping does not swallow inner FunctionClauseError" do
    defmodule InfoInnerErrorLiveView do
      use LiveView

      @impl true
      def authorize do
        %{
          redirect_path: "/",
          info_context: %{
            default: fn _socket, _msg -> %{} end
          },
          info_mapping: &info_mapping/1
        }
      end

      defp info_mapping({:trigger_inner_error, value}) do
        # This calls a helper that raises FunctionClauseError internally
        inner_helper(value)
      end

      defp inner_helper(:ok), do: %{default: ~CAP(read_items)}
    end

    test "reraises FunctionClauseError from inner function calls" do
      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, InfoInnerErrorLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)

      assert_raise FunctionClauseError, ~r/inner_helper\/1/, fn ->
        simulate_handle_info(socket, {:trigger_inner_error, :bad_value})
      end
    end
  end

  describe "info_mapping not configured" do
    defmodule NoInfoMappingLiveView do
      use LiveView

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
          # No info_mapping configured
        }
      end
    end

    test "continues without authorization when info_mapping is not configured" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, NoInfoMappingLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)

      # Messages should pass through without authorization
      assert {:cont, _socket} = simulate_handle_info(socket, {:any_message, %{data: "anything"}})
    end
  end

  describe "info_mapping redirect_path configuration" do
    defmodule InfoCustomRedirectLiveView do
      use LiveView

      @impl true
      def authorize do
        %{
          redirect_path: "/custom/info/redirect",
          info_context: %{
            default: fn _socket, _msg -> %{} end
          },
          info_mapping: &info_mapping/1
        }
      end

      defp info_mapping({:write_action, _}), do: %{default: ~CAP(write_items)}
    end

    @tag capture_log: true
    test "uses custom redirect_path when message is denied" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, InfoCustomRedirectLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)

      assert {:halt, denied_socket} = simulate_handle_info(socket, {:write_action, %{}})
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :error) == @event_denied_flash
    end
  end

  describe "info_mapping with various message shapes" do
    defmodule InfoVariousShapesLiveView do
      use LiveView

      @impl true
      def authorize do
        %{
          redirect_path: "/",
          info_context: %{
            default: fn _socket, _msg -> %{} end
          },
          info_mapping: &info_mapping/1
        }
      end

      # Atom message
      defp info_mapping(:simple_atom), do: %{default: ~CAP(read_items)}

      # Two-element tuple
      defp info_mapping({:two_tuple, _data}), do: %{default: ~CAP(read_items)}

      # Three-element tuple
      defp info_mapping({:three_tuple, _a, _b}), do: %{default: ~CAP(read_items)}

      # Map message
      defp info_mapping(%{type: :map_message}), do: %{default: ~CAP(read_items)}

      # Struct message
      defp info_mapping(%TestResource{}), do: %{default: ~CAP(read_items)}

      # PubSub-style broadcast
      defp info_mapping(%Broadcast{event: _}), do: %{default: ~CAP(read_items)}
    end

    test "handles atom messages" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, InfoVariousShapesLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert {:cont, _socket} = simulate_handle_info(socket, :simple_atom)
    end

    test "handles two-element tuple messages" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, InfoVariousShapesLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert {:cont, _socket} = simulate_handle_info(socket, {:two_tuple, %{id: 1}})
    end

    test "handles three-element tuple messages" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, InfoVariousShapesLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert {:cont, _socket} = simulate_handle_info(socket, {:three_tuple, "a", "b"})
    end

    test "handles map messages" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, InfoVariousShapesLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert {:cont, _socket} = simulate_handle_info(socket, %{type: :map_message, data: "test"})
    end

    test "handles struct messages" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, InfoVariousShapesLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert {:cont, _socket} = simulate_handle_info(socket, %TestResource{id: "1", owner_id: "user-1", public: false})
    end

    test "handles Phoenix.Socket.Broadcast messages" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, InfoVariousShapesLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      broadcast = %Broadcast{topic: "room:1", event: "new_msg", payload: %{}}
      assert {:cont, _socket} = simulate_handle_info(socket, broadcast)
    end
  end

  describe "complete flow with info_mapping" do
    defmodule CompleteInfoLiveViewExample do
      @moduledoc false
      use LiveView

      @impl true
      def authorize do
        %{
          redirect_path: "/unauthorized",
          live_action_context: %{
            item: &live_action_context/3
          },
          live_action_mappings: %{
            index: %{item: ~CAP(read_items)},
            show: %{item: ~CAP(read_items)}
          },
          event_context: %{
            item: &event_context/2
          },
          event_mappings: %{
            "delete" => %{item: ~CAP(write_items)}
          },
          info_context: %{
            item: &info_context/2
          },
          info_mapping: &info_mapping/1
        }
      end

      defp live_action_context(_socket, :show, params) do
        %{id: params["id"], owner_id: "owner-1", public: false}
      end

      defp live_action_context(_socket, _live_action, _params), do: %{}

      defp event_context(_socket, params) do
        %{id: params["item_id"], owner_id: "owner-1", public: false}
      end

      defp info_context(_socket, {_action, item}), do: item
      defp info_context(_socket, _msg), do: %{}

      defp info_mapping({:item_updated, _item}), do: %{item: ~CAP(read_items)}
      defp info_mapping({:item_deleted, _item}), do: %{item: ~CAP(write_items)}
      defp info_mapping(:broadcast_notification), do: :skip
      defp info_mapping(_), do: :skip
    end

    test "owner receives item_updated message" do
      hold(fn _context, _user ->
        ~CAP(read_items write_items)
      end)

      socket =
        [current_user: %{id: "owner-1"}, live_action: :show]
        |> build_socket()
        |> Map.put(:view, CompleteInfoLiveViewExample)

      {:cont, socket} = Hooks.on_mount(Host, %{"id" => "item-123"}, %{}, socket)

      item = %{id: "item-123", owner_id: "owner-1", public: false}
      assert {:cont, _socket} = simulate_handle_info(socket, {:item_updated, item})
    end

    @tag capture_log: true
    test "non-owner is denied item_deleted message and redirected" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "other-user"}, live_action: :show]
        |> build_socket()
        |> Map.put(:view, CompleteInfoLiveViewExample)

      {:cont, socket} = Hooks.on_mount(Host, %{"id" => "item-123"}, %{}, socket)

      item = %{id: "item-123", owner_id: "owner-1", public: false}
      assert {:halt, _denied_socket} = simulate_handle_info(socket, {:item_deleted, item})
    end

    test "admin receives any message" do
      hold(fn _context, _user ->
        ~CAP(read_items write_items system_admin)
      end)

      socket =
        [current_user: %{id: "admin-1", is_admin: true}, live_action: :show]
        |> build_socket()
        |> Map.put(:view, CompleteInfoLiveViewExample)

      {:cont, socket} = Hooks.on_mount(Host, %{"id" => "item-123"}, %{}, socket)

      item = %{id: "item-123", owner_id: "someone-else", public: false}
      assert {:cont, _socket} = simulate_handle_info(socket, {:item_deleted, item})
    end

    test "broadcast notifications are skipped for all users" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, CompleteInfoLiveViewExample)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert {:cont, _socket} = simulate_handle_info(socket, :broadcast_notification)
    end

    test "unknown messages fall through to catch-all skip" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, CompleteInfoLiveViewExample)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert {:cont, _socket} = simulate_handle_info(socket, {:completely_unknown, %{}})
    end
  end

  describe "assigns current_capabilities to socket" do
    defmodule CapabilitiesAssignLiveView do
      use LiveView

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

    test "assigns current_capabilities when authorized" do
      hold(fn _context, _user ->
        ~CAP(read_items write_items system_admin)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, CapabilitiesAssignLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)

      assert socket.assigns[:current_capabilities] == %{
               default: ~CAP(read_items write_items system_admin)
             }

      {:cont, updated_socket} = simulate_handle_params(socket, %{})

      assert updated_socket.assigns[:current_capabilities] == %{
               default: ~CAP(read_items write_items system_admin)
             }
    end
  end

  describe "live_action is nil" do
    defmodule NilLiveActionLiveView do
      use LiveView

      @impl true
      def authorize do
        %{
          redirect_path: "/",
          live_action_context: %{
            default: fn _socket, _live_action, _params -> %{} end
          },
          live_action_mappings: %{
            nil => %{default: ~CAP(read_items)},
            index: %{default: ~CAP(read_items)}
          }
        }
      end
    end

    test "authorizes when live_action is nil and mapping exists" do
      hold(fn _context, _user ->
        ~CAP(read_items)
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: nil]
        |> build_socket()
        |> Map.put(:view, NilLiveActionLiveView)

      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert {:cont, _socket} = simulate_handle_params(socket, %{})
    end

    @tag capture_log: true
    test "denies access when live_action is nil and user lacks capabilities" do
      hold(fn _context, _user ->
        []
      end)

      socket =
        [current_user: %{id: "user-1"}, live_action: nil]
        |> build_socket()
        |> Map.put(:view, NilLiveActionLiveView)

      assert {:halt, denied_socket} = Hooks.on_mount(Host, %{}, %{}, socket)
      assert denied_socket.redirected == {:redirect, %{to: "/", status: 302}}
      assert Phoenix.Flash.get(denied_socket.assigns.flash, :error) == @access_denied_flash
    end

    defmodule NoNilMappingLiveView do
      use LiveView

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

    test "raises error when live_action is nil and no mapping exists" do
      socket =
        [current_user: %{id: "user-1"}, live_action: nil]
        |> build_socket()
        |> Map.put(:view, NoNilMappingLiveView)

      expected_error = """
      No required capabilities defined for live_action nil in Cap.LiveView.HooksTest.NoNilMappingLiveView.

      Existing mappings: :index

      To fix this, add a mapping in your authorize/0 callback:

          live_action_mappings: %{
            nil: %{default: ~CAP(required_capability)},  # Capability check
            nil: :skip                                   # To skip authorization
          }
      """

      assert_raise ArgumentError, expected_error, fn ->
        Hooks.on_mount(Host, %{}, %{}, socket)
      end
    end
  end

  describe "compile-time validation" do
    test "validates event handlers in live views are mapped" do
      msg =
        ~r/No authorization mapping for event "test_event" in Cap.LiveView.HooksTest.TestView1/

      assert_raise ArgumentError, msg, fn ->
        defmodule TestView1 do
          @moduledoc false
          use LiveView

          @impl true
          def authorize do
            %{redirect_path: "/"}
          end

          def handle_event("test_event", _params, socket), do: {:noreply, socket}
        end
      end
    end

    test "raises when handle_event does not pattern match on event name" do
      msg =
        ~r/authorize\/0 callback cannot be used with handle_event\/3 clauses that do not pattern match directly on the event name/

      assert_raise ArgumentError, msg, fn ->
        defmodule TestView11 do
          @moduledoc false
          use LiveView

          @impl true
          def authorize do
            %{redirect_path: "/"}
          end

          def handle_event(event, _params, socket) when is_binary(event), do: {:noreply, socket}
        end
      end
    end

    test "validates live action mappings against live actions in route table" do
      view_module = Module.concat(__MODULE__, "TestView2")

      msg =
        ~r/No required capabilities defined for live_action nil in Cap.LiveView.HooksTest.TestView2/

      assert_raise ArgumentError, msg, fn ->
        defmodule TestRouter do
          use Phoenix.Router

          import Phoenix.LiveView.Router

          live "/", view_module
        end

        defmodule TestView2 do
          @moduledoc false
          use Phoenix.LiveView
          use Cap.LiveView, host: Host, router: Cap.LiveView.HooksTest.TestRouter

          @impl true
          def authorize do
            %{redirect_path: "/"}
          end
        end
      end
    end

    test "raises when the router is neither named nor declined" do
      error =
        assert_raise ArgumentError, fn ->
          defmodule RouterlessView do
            @moduledoc false
            use Phoenix.LiveView
            use Cap.LiveView, host: Host

            def authorize, do: %{redirect_path: "/"}
          end
        end

      assert error.message =~ "use Cap.LiveView needs to know the router"
      assert error.message =~ "router: MyAppWeb.Router"
      assert error.message =~ "router: false"
    end

    test "raises when the host is left out" do
      assert_raise ArgumentError, ~r/use Cap.LiveView needs the application's Cap.Host module/, fn ->
        defmodule HostlessView do
          @moduledoc false
          use Phoenix.LiveView
          use Cap.LiveView

          def authorize, do: %{redirect_path: "/"}
        end
      end
    end

    test "validates handle_info in live views is mapped" do
      msg =
        ~r/No required `:info_mapping` defined for `handle_info` implementation in Cap.LiveView.HooksTest.TestView3/

      assert_raise ArgumentError, msg, fn ->
        defmodule TestView3 do
          @moduledoc false
          use LiveView

          @impl true
          def authorize do
            %{redirect_path: "/"}
          end

          def handle_info(_msg, socket), do: {:noreply, socket}
        end
      end
    end

    test "validates handle_info in live views requires `info_context` config key" do
      expected_error = """
      Missing or invalid :info_context in Cap.LiveView.HooksTest.TestView4.

      :info_context must be a map of context functions when :info_mapping is present.

      To fix this, add :info_context in your authorize/0 callback:

          info_context: %{
            default: &my_context_function/2
          }
      """

      assert_raise ArgumentError, expected_error, fn ->
        defmodule TestView4 do
          @moduledoc false
          use LiveView

          @impl true
          def authorize do
            %{
              redirect_path: "/",
              info_mapping: &info_mapping/1
            }
          end

          defp info_mapping(_msg), do: %{default: ~CAP(read)}

          def handle_info(_msg, socket), do: {:noreply, socket}
        end
      end
    end

    test "validates live_action_mappings requires live_action_context" do
      expected_error = """
      Missing or invalid :live_action_context in Cap.LiveView.HooksTest.TestView5.

      :live_action_context must be a map of context functions when :live_action_mappings is present.

      To fix this, add :live_action_context in your authorize/0 callback:

          live_action_context: %{
            default: &my_context_function/3
          }
      """

      assert_raise ArgumentError, expected_error, fn ->
        defmodule TestView5 do
          @moduledoc false
          use LiveView

          @impl true
          def authorize do
            %{
              redirect_path: "/",
              live_action_mappings: %{
                index: %{default: ~CAP(read)}
              }
            }
          end
        end
      end
    end

    test "validates event_mappings requires event_context" do
      expected_error = """
      Missing or invalid :event_context in Cap.LiveView.HooksTest.TestView6.

      :event_context must be a map of context functions when :event_mappings is present.

      To fix this, add :event_context in your authorize/0 callback:

          event_context: %{
            default: &my_context_function/2
          }
      """

      assert_raise ArgumentError, expected_error, fn ->
        defmodule TestView6 do
          @moduledoc false
          use LiveView

          @impl true
          def authorize do
            %{
              redirect_path: "/",
              event_mappings: %{
                "create" => %{default: ~CAP(write)}
              }
            }
          end
        end
      end
    end

    test "validates event_context must be a map" do
      expected_error = """
      Missing or invalid :event_context in Cap.LiveView.HooksTest.TestView8.

      :event_context must be a map of context functions when :event_mappings is present.

      To fix this, add :event_context in your authorize/0 callback:

          event_context: %{
            default: &my_context_function/2
          }
      """

      assert_raise ArgumentError, expected_error, fn ->
        defmodule TestView8 do
          @moduledoc false
          use LiveView

          @impl true
          def authorize do
            %{
              redirect_path: "/",
              event_context: :not_a_map,
              event_mappings: %{
                "create" => %{default: ~CAP(write)}
              }
            }
          end
        end
      end
    end

    test "validates info_mapping requires info_context even without handle_info" do
      expected_error = """
      Missing or invalid :info_context in Cap.LiveView.HooksTest.TestView7.

      :info_context must be a map of context functions when :info_mapping is present.

      To fix this, add :info_context in your authorize/0 callback:

          info_context: %{
            default: &my_context_function/2
          }
      """

      assert_raise ArgumentError, expected_error, fn ->
        defmodule TestView7 do
          @moduledoc false
          use LiveView

          @impl true
          def authorize do
            %{
              redirect_path: "/",
              info_mapping: fn _msg -> :skip end
            }
          end
        end
      end
    end

    test "validates redirect_path is required for live views" do
      expected_error = """
      Missing required :redirect_path in Cap.LiveView.HooksTest.TestView9.

      Your authorize/0 callback must include a redirect_path:

          redirect_path: ~p"/",  # path to redirect on access denial
      """

      assert_raise ArgumentError, expected_error, fn ->
        defmodule TestView9 do
          @moduledoc false
          use LiveView

          @impl true
          def authorize do
            %{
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
    end

    test "validates redirect_path value type" do
      expected_error = """
      Unsupported redirect_path value in Cap.LiveView.HooksTest.TestView10.

      redirect_path must be a string, a 0-arity function, or a 2-arity function (receives socket/conn and params).
      """

      assert_raise ArgumentError, expected_error, fn ->
        defmodule TestView10 do
          @moduledoc false
          use LiveView

          @impl true
          def authorize do
            %{
              redirect_path: fn _socket -> "/one-arity/redirect" end,
              live_action_context: %{
                default: fn _socket, _live_action, _params -> %{} end
              },
              live_action_mappings: %{
                index: %{default: ~CAP(write_items)}
              }
            }
          end
        end
      end
    end

    test "raises when live_action_mappings contains a bare capability" do
      msg =
        ~r/Invalid bare capability :read_items in context :default of :index in Cap.LiveView.HooksTest.TestView12/

      assert_raise ArgumentError, msg, fn ->
        defmodule TestView12 do
          @moduledoc false
          use LiveView

          @impl true
          def authorize do
            %{
              redirect_path: "/",
              live_action_context: %{
                default: fn _socket, _live_action, _params -> %{} end
              },
              live_action_mappings: %{
                index: %{default: [:read_items]}
              }
            }
          end
        end
      end
    end

    test "raises when event_mappings contains a bare capability" do
      msg =
        ~r/Invalid bare capability :write_items in context :default of "create" in Cap.LiveView.HooksTest.TestView13/

      assert_raise ArgumentError, msg, fn ->
        defmodule TestView13 do
          @moduledoc false
          use LiveView

          @impl true
          def authorize do
            %{
              redirect_path: "/",
              event_context: %{
                default: fn _socket, _params -> %{} end
              },
              event_mappings: %{
                "create" => %{default: [:write_items]}
              }
            }
          end
        end
      end
    end

    test "raises when live_action_mappings references undefined context key" do
      expected_error = """
      Missing context function for :resource in :live_action_context in Cap.LiveView.HooksTest.TestView14.

      To fix this, add :resource in the :live_action_context authorize/0 callback:

        live_action_context: %{
          resource: &my_context_function/3
        }
      """

      assert_raise ArgumentError, expected_error, fn ->
        defmodule TestView14 do
          @moduledoc false
          use LiveView

          @impl true
          def authorize do
            %{
              redirect_path: "/",
              live_action_context: %{
                default: fn _socket, _live_action, _params -> %{} end
              },
              live_action_mappings: %{
                index: %{resource: ~CAP(read_items)}
              }
            }
          end
        end
      end
    end

    test "raises when event_mappings references undefined context key" do
      expected_error = """
      Missing context function for :resource in :event_context in Cap.LiveView.HooksTest.TestView15.

      To fix this, add :resource in the :event_context authorize/0 callback:

        event_context: %{
          resource: &my_context_function/2
        }
      """

      assert_raise ArgumentError, expected_error, fn ->
        defmodule TestView15 do
          @moduledoc false
          use LiveView

          @impl true
          def authorize do
            %{
              redirect_path: "/",
              event_context: %{
                default: fn _socket, _params -> %{} end
              },
              event_mappings: %{
                "create" => %{resource: ~CAP(write_items)}
              }
            }
          end
        end
      end
    end

    test "raises when using unknown ~CAP capability" do
      assert_raise ArgumentError, ~r/unknown capability "delete"/, fn ->
        defmodule TestView16 do
          @moduledoc false
          use LiveView

          @impl true
          def authorize do
            %{
              redirect_path: "/",
              live_action_context: %{
                default: fn _socket, _live_action, _params -> %{} end
              },
              live_action_mappings: %{
                index: %{default: ~CAP(delete)}
              }
            }
          end
        end
      end
    end
  end

  describe "the host's deny/3" do
    defmodule RecordingHost do
      @moduledoc false
      use Cap.Host

      @impl Cap.Host
      def principal(%{assigns: assigns}), do: assigns[:current_user]

      @impl Cap.Host
      def capabilities(_context, _principal), do: []

      @impl Cap.Host
      def deny(:live_action, socket, %{redirect: {redirect_opts, _flash}} = details) do
        send(self(), {:denied, :live_action, details})

        socket
        |> Phoenix.Component.assign(:denied_by_host, :live_action)
        |> Phoenix.LiveView.redirect(redirect_opts)
      end

      def deny(kind, socket, details) do
        send(self(), {:denied, kind, details})
        Phoenix.Component.assign(socket, :denied_by_host, kind)
      end
    end

    defmodule ForgetfulHost do
      @moduledoc false
      use Cap.Host

      @impl Cap.Host
      def principal(_socket), do: nil

      @impl Cap.Host
      def capabilities(_context, _principal), do: []

      @impl Cap.Host
      def deny(_kind, socket, _details), do: socket
    end

    @tag capture_log: true
    test "a denied live action the host did not redirect fails instead of staying on the page" do
      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, __MODULE__.LiveViewWithAuthorize)

      assert_raise ArgumentError, ~r/deny\/3 did not redirect the denied live action :index/, fn ->
        Hooks.on_mount(ForgetfulHost, %{}, %{}, socket)
      end
    end

    @tag capture_log: true
    test "is told which live action was denied, with the redirect resolved" do
      socket =
        [current_user: %{id: "user-1"}, live_action: :index]
        |> build_socket()
        |> Map.put(:view, __MODULE__.LiveViewWithAuthorize)

      assert {:halt, %{assigns: %{denied_by_host: :live_action}}} = Hooks.on_mount(RecordingHost, %{}, %{}, socket)

      assert_received {:denied, :live_action, details}
      assert details.module == __MODULE__.LiveViewWithAuthorize
      assert details.action == :index
      assert details.redirect == {[to: "/"], nil}
      assert details.authorize.live_action_mappings == %{index: %{default: ~CAP(read_items)}}
    end

    @tag capture_log: true
    test "a denied event is halted with the socket the host returned" do
      socket =
        [current_user: %{id: "user-1"}]
        |> build_socket()
        |> Map.put(:view, __MODULE__.EventSimpleActionLiveView)

      # No live action mapping, so the mount passes and only the event is checked.
      assert {:cont, socket} = Hooks.on_mount(RecordingHost, %{}, %{}, socket)

      assert {:halt, %{assigns: %{denied_by_host: :live_event}}} = simulate_handle_event(socket, "create", %{})

      assert_received {:denied, :live_event, details}
      assert details.module == __MODULE__.EventSimpleActionLiveView
      assert details.event == "create"
      refute Map.has_key?(details, :redirect)
    end
  end

  describe "telemetry" do
    setup do
      handler = {__MODULE__, make_ref()}
      test_pid = self()

      :telemetry.attach_many(
        handler,
        [[:cap, :authorize, :allow], [:cap, :authorize, :deny]],
        # The handler runs in the process that authorized. Other tests run
        # concurrently and emit the same events; only this test's count.
        fn event, _measurements, metadata, _config ->
          if self() == test_pid, do: send(test_pid, {:telemetry, event, metadata})
        end,
        nil
      )

      on_exit(fn -> :telemetry.detach(handler) end)
    end

    test "an allowed live action reports what the principal holds per context" do
      hold(fn _context, _user -> ~CAP(read_items) end)
      principal = %{id: "user-1"}

      socket =
        [current_user: principal, live_action: :index]
        |> build_socket()
        |> Map.put(:view, __MODULE__.LiveViewWithAuthorize)

      assert {:cont, _socket} = Hooks.on_mount(Host, %{}, %{}, socket)

      assert_received {:telemetry, [:cap, :authorize, :allow],
                       %{
                         kind: :live_action,
                         module: __MODULE__.LiveViewWithAuthorize,
                         action: :index,
                         capabilities: %{default: capabilities},
                         principal: ^principal
                       }}

      assert capabilities == ~CAP(read_items)
    end

    @tag capture_log: true
    test "a message decision reports the door without the message payload" do
      principal = %{id: "user-1"}

      socket =
        [current_user: principal, live_action: :index]
        |> build_socket()
        |> Map.put(:view, __MODULE__.InfoSimpleActionLiveView)

      hold(fn _context, _user -> ~CAP(read_items) end)
      {:cont, socket} = Hooks.on_mount(Host, %{}, %{}, socket)

      assert {:cont, _socket} = simulate_handle_info(socket, {:read_notification, %{secret: 1}})
      assert_received {:telemetry, [:cap, :authorize, :allow], allowed}
      assert %{kind: :live_info, module: __MODULE__.InfoSimpleActionLiveView} = allowed
      refute Map.has_key?(allowed, :message)

      hold(fn _context, _user -> [] end)
      assert {:halt, _socket} = simulate_handle_info(socket, {:write_notification, %{secret: 1}})
      assert_received {:telemetry, [:cap, :authorize, :deny], denied}
      assert %{kind: :live_info, principal: ^principal} = denied
      refute Map.has_key?(denied, :message)
    end

    @tag capture_log: true
    test "a denied live action reports the door and the principal" do
      hold(fn _context, _user -> [] end)
      principal = %{id: "user-1"}

      socket =
        [current_user: principal, live_action: :index]
        |> build_socket()
        |> Map.put(:view, __MODULE__.LiveViewWithAuthorize)

      assert {:halt, _socket} = Hooks.on_mount(Host, %{}, %{}, socket)

      assert_received {:telemetry, [:cap, :authorize, :deny],
                       %{
                         kind: :live_action,
                         module: __MODULE__.LiveViewWithAuthorize,
                         action: :index,
                         principal: ^principal
                       }}

      refute_received {:telemetry, [:cap, :authorize, :allow], _metadata}
    end
  end
end
