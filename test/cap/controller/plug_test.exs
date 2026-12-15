defmodule Cap.Controller.PlugTest.Registry do
  @moduledoc false
  use Cap.Registry, capabilities: [:read, :write, :read_items, :write_items]
end

defmodule Cap.Controller.PlugTest.Host do
  @moduledoc false
  use Cap.Host

  @impl Cap.Host
  def principal(%{assigns: assigns}), do: assigns[:current_user]

  # What the principal holds is whatever the test said with `hold/1`, kept in
  # the test process: the plug runs there.
  @impl Cap.Host
  def capabilities(context, principal), do: Process.get(__MODULE__).(context, principal)
end

defmodule Cap.Controller.PlugTest.Controller do
  @moduledoc false
  defmacro __using__(_opts) do
    quote do
      use Phoenix.Controller, formats: [:html, :json]
      use Cap.Controller, host: Cap.Controller.PlugTest.Host, router: false

      import Cap.Controller.PlugTest.Registry, only: [sigil_CAP: 2]
    end
  end
end

defmodule Cap.Controller.PlugTest do
  use ExUnit.Case, async: true

  import Cap.Controller.PlugTest.Registry, only: [sigil_CAP: 2]
  import Phoenix.ConnTest, only: [redirected_to: 1]

  alias Cap.Controller.Plug, as: ControllerPlug
  alias Cap.Controller.PlugTest.Controller
  alias Cap.Controller.PlugTest.Host

  defmodule TestResource do
    @moduledoc false
    defstruct [:id, :owner_id, :public]
  end

  @access_denied_flash "You are not authorized to access this page"

  setup do
    {:ok, conn: Plug.Test.conn(:get, "/")}
  end

  defp hold(capabilities_fn), do: Process.put(Host, capabilities_fn)

  defp build_conn_with_controller(conn, controller_module, action, assigns \\ []) do
    conn =
      conn
      |> Plug.Test.init_test_session(%{})
      |> Plug.Conn.fetch_session()
      |> Phoenix.Controller.fetch_flash([])
      |> Plug.Conn.put_private(:phoenix_controller, controller_module)
      |> Plug.Conn.put_private(:phoenix_action, action)

    Enum.reduce(assigns, conn, fn {key, value}, acc ->
      Plug.Conn.assign(acc, key, value)
    end)
  end

  describe "call/2 when controller does not define authorize/0" do
    defmodule ControllerWithoutAuthorize do
      @moduledoc false
    end

    test "continues without authorization", %{conn: conn} do
      conn = build_conn_with_controller(conn, ControllerWithoutAuthorize, :index)
      result = ControllerPlug.call(conn, Host)

      refute result.halted
    end
  end

  describe "action_mappings with simple capabilities" do
    defmodule SimpleActionController do
      use Controller

      @impl true
      def authorize do
        %{
          context: %{
            default: fn _action, conn, _params -> %{user: conn.assigns[:current_user]} end
          },
          redirect_path: "/",
          action_mappings: %{
            index: %{default: ~CAP(read)},
            create: %{default: ~CAP(write)}
          }
        }
      end
    end

    test "allows access when user has required capabilities", %{conn: conn} do
      hold(fn _context, _user ->
        ~CAP(read)
      end)

      conn = build_conn_with_controller(conn, SimpleActionController, :index, current_user: %{id: "user-1"})

      result = ControllerPlug.call(conn, Host)

      refute result.halted
    end

    @tag capture_log: true
    test "denies access when user lacks required capabilities", %{conn: conn} do
      hold(fn _context, _user ->
        ~CAP(read)
      end)

      conn = build_conn_with_controller(conn, SimpleActionController, :create, current_user: %{id: "user-1"})

      result = ControllerPlug.call(conn, Host)

      assert result.halted
      assert redirected_to(result) == "/"
      assert Phoenix.Flash.get(result.assigns.flash, :error) == @access_denied_flash
    end

    @tag capture_log: true
    test "denies access for unauthenticated users (nil user)", %{conn: conn} do
      hold(fn _context, nil ->
        []
      end)

      conn = build_conn_with_controller(conn, SimpleActionController, :index, current_user: nil)

      result = ControllerPlug.call(conn, Host)

      assert result.halted
      assert redirected_to(result) == "/"
      assert Phoenix.Flash.get(result.assigns.flash, :error) == @access_denied_flash
    end

    test "raises error when action is not in mappings", %{conn: conn} do
      conn = build_conn_with_controller(conn, SimpleActionController, :update, current_user: %{id: "user-1"})

      expected_error = """
      No authorization mapping for action :update in Cap.Controller.PlugTest.SimpleActionController.

      Existing mappings: :index, :create

      To fix this, add a mapping in your authorize/0 callback:

          action_mappings: %{
            update: %{example: ~CAP(write)}, # Check `example` context
            # or
            update: %{other: ~CAP(write)},   # Check `other` context
            # or
            update: :skip                    # To skip authorization
          }
      """

      assert_raise ArgumentError, expected_error, fn ->
        ControllerPlug.call(conn, Host)
      end
    end
  end

  describe "action_mappings with :skip" do
    defmodule SkipActionController do
      use Controller

      @impl true
      def authorize do
        %{
          context: %{
            default: fn _action, conn, _params -> %{user: conn.assigns[:current_user]} end
          },
          redirect_path: "/",
          action_mappings: %{
            index: %{default: ~CAP(read)},
            health: :skip
          }
        }
      end
    end

    test "skips authorization when action mapping is :skip", %{conn: conn} do
      conn = build_conn_with_controller(conn, SkipActionController, :health, current_user: %{id: "user-1"})

      result = ControllerPlug.call(conn, Host)

      refute result.halted
    end
  end

  describe "action_mappings with resource context" do
    defmodule FetcherController do
      use Controller

      alias Cap.Controller.PlugTest.TestResource

      @impl true
      def authorize do
        %{
          context: %{
            resource: &fetch_resource/3
          },
          redirect_path: "/",
          action_mappings: %{
            show: %{resource: ~CAP(read)},
            update: %{resource: ~CAP(write)}
          }
        }
      end

      defp fetch_resource(_action, _conn, params) do
        %TestResource{id: params["id"], owner_id: "user-123", public: false}
      end
    end

    test "fetches resource and allows access when user has required capabilities", %{conn: conn} do
      hold(fn %TestResource{owner_id: "user-123"}, _user ->
        ~CAP(read)
      end)

      conn =
        conn
        |> Map.put(:params, %{"id" => "resource-1"})
        |> build_conn_with_controller(FetcherController, :show, current_user: %{id: "user-123"})

      result = ControllerPlug.call(conn, Host)

      refute result.halted
      assert result.assigns.authz[:resource]
      assert result.assigns.authz[:resource].id == "resource-1"
    end

    @tag capture_log: true
    test "fetches resource and denies access when user lacks required capabilities", %{conn: conn} do
      hold(fn %TestResource{}, _user ->
        ~CAP(read)
      end)

      conn =
        conn
        |> Map.put(:params, %{"id" => "resource-1"})
        |> build_conn_with_controller(FetcherController, :update, current_user: %{id: "other-user"})

      result = ControllerPlug.call(conn, Host)

      assert result.halted
      assert redirected_to(result) == "/"
      assert Phoenix.Flash.get(result.assigns.flash, :error) == @access_denied_flash
    end
  end

  describe "redirect_path configuration" do
    defmodule CustomRedirectController do
      use Controller

      @impl true
      def authorize do
        %{
          context: %{
            default: fn _action, conn, _params -> %{user: conn.assigns[:current_user]} end
          },
          redirect_path: "/custom/redirect",
          action_mappings: %{index: %{default: ~CAP(write)}}
        }
      end
    end

    @tag capture_log: true
    test "uses custom redirect_path when provided", %{conn: conn} do
      hold(fn _context, _user ->
        ~CAP(read)
      end)

      conn = build_conn_with_controller(conn, CustomRedirectController, :index, current_user: %{id: "user-1"})

      result = ControllerPlug.call(conn, Host)

      assert result.halted
      assert redirected_to(result) == "/custom/redirect"
      assert Phoenix.Flash.get(result.assigns.flash, :error) == @access_denied_flash
    end

    defmodule FunctionStringRedirectController do
      use Controller

      @impl true
      def authorize do
        %{
          context: %{
            default: fn _action, conn, _params -> %{user: conn.assigns[:current_user]} end
          },
          redirect_path: fn _conn, _params -> "/fn-string/redirect" end,
          action_mappings: %{index: %{default: ~CAP(write)}}
        }
      end
    end

    @tag capture_log: true
    test "uses default flash when redirect_path function returns a bare string", %{conn: conn} do
      hold(fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        build_conn_with_controller(conn, FunctionStringRedirectController, :index, current_user: %{id: "user-1"})

      result = ControllerPlug.call(conn, Host)

      assert result.halted
      assert redirected_to(result) == "/fn-string/redirect"
      assert Phoenix.Flash.get(result.assigns.flash, :error) == @access_denied_flash
    end
  end

  describe "redirect_path returning a {path, level, message} tuple" do
    defmodule TupleRedirectController do
      use Controller

      @impl true
      def authorize do
        %{
          context: %{
            default: fn _action, conn, _params -> %{user: conn.assigns[:current_user]} end
          },
          redirect_path: fn _conn, _params -> {"/tuple/redirect", :error, "Custom controller message"} end,
          action_mappings: %{index: %{default: ~CAP(write)}}
        }
      end
    end

    @tag capture_log: true
    test "uses custom flash message from redirect_path tuple", %{conn: conn} do
      hold(fn _context, _user ->
        ~CAP(read)
      end)

      conn = build_conn_with_controller(conn, TupleRedirectController, :index, current_user: %{id: "user-1"})

      result = ControllerPlug.call(conn, Host)

      assert result.halted
      assert redirected_to(result) == "/tuple/redirect"
      assert Phoenix.Flash.get(result.assigns.flash, :error) == "Custom controller message"
    end

    defmodule ZeroArityTupleRedirectController do
      use Controller

      @impl true
      def authorize do
        %{
          context: %{
            default: fn _action, conn, _params -> %{user: conn.assigns[:current_user]} end
          },
          redirect_path: fn -> {"/zero-arity/redirect", :error, "Zero arity controller message"} end,
          action_mappings: %{index: %{default: ~CAP(write)}}
        }
      end
    end

    @tag capture_log: true
    test "uses custom flash message from 0-arity redirect_path tuple", %{conn: conn} do
      hold(fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        build_conn_with_controller(conn, ZeroArityTupleRedirectController, :index, current_user: %{id: "user-1"})

      result = ControllerPlug.call(conn, Host)

      assert result.halted
      assert redirected_to(result) == "/zero-arity/redirect"
      assert Phoenix.Flash.get(result.assigns.flash, :error) == "Zero arity controller message"
    end

    defmodule ExternalTupleRedirectController do
      use Controller

      @impl true
      def authorize do
        %{
          context: %{
            default: fn _action, conn, _params -> %{user: conn.assigns[:current_user]} end
          },
          redirect_path: fn _conn, _params -> {"https://example.com/external", :error, "External custom message"} end,
          action_mappings: %{index: %{default: ~CAP(write)}}
        }
      end
    end

    @tag capture_log: true
    test "uses custom flash message from external redirect_path tuple", %{conn: conn} do
      hold(fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        build_conn_with_controller(conn, ExternalTupleRedirectController, :index, current_user: %{id: "user-1"})

      result = ControllerPlug.call(conn, Host)

      assert result.halted
      assert redirected_to(result) == "https://example.com/external"
      assert Phoenix.Flash.get(result.assigns.flash, :error) == "External custom message"
    end

    defmodule InfoLevelTupleRedirectController do
      use Controller

      @impl true
      def authorize do
        %{
          context: %{
            default: fn _action, conn, _params -> %{user: conn.assigns[:current_user]} end
          },
          redirect_path: fn _conn, _params -> {"/info/redirect", :info, "Helpful guidance"} end,
          action_mappings: %{index: %{default: ~CAP(write)}}
        }
      end
    end

    @tag capture_log: true
    test "uses custom level and message from 3-tuple", %{conn: conn} do
      hold(fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        build_conn_with_controller(conn, InfoLevelTupleRedirectController, :index, current_user: %{id: "user-1"})

      result = ControllerPlug.call(conn, Host)

      assert result.halted
      assert redirected_to(result) == "/info/redirect"
      assert Phoenix.Flash.get(result.assigns.flash, :info) == "Helpful guidance"
      refute Phoenix.Flash.get(result.assigns.flash, :error)
    end

    defmodule WarningLevelTupleRedirectController do
      use Controller

      @impl true
      def authorize do
        %{
          context: %{
            default: fn _action, conn, _params -> %{user: conn.assigns[:current_user]} end
          },
          redirect_path: fn _conn, _params -> {"/warning/redirect", :warning, "Heads up"} end,
          action_mappings: %{index: %{default: ~CAP(write)}}
        }
      end
    end

    @tag capture_log: true
    test "accepts :warning level", %{conn: conn} do
      hold(fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        build_conn_with_controller(conn, WarningLevelTupleRedirectController, :index, current_user: %{id: "user-1"})

      result = ControllerPlug.call(conn, Host)

      assert result.halted
      assert redirected_to(result) == "/warning/redirect"
      assert Phoenix.Flash.get(result.assigns.flash, :warning) == "Heads up"
    end

    defmodule SuccessLevelTupleRedirectController do
      use Controller

      @impl true
      def authorize do
        %{
          context: %{
            default: fn _action, conn, _params -> %{user: conn.assigns[:current_user]} end
          },
          redirect_path: fn _conn, _params -> {"/success/redirect", :success, "All set"} end,
          action_mappings: %{index: %{default: ~CAP(write)}}
        }
      end
    end

    @tag capture_log: true
    test "accepts :success level", %{conn: conn} do
      hold(fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        build_conn_with_controller(conn, SuccessLevelTupleRedirectController, :index, current_user: %{id: "user-1"})

      result = ControllerPlug.call(conn, Host)

      assert result.halted
      assert redirected_to(result) == "/success/redirect"
      assert Phoenix.Flash.get(result.assigns.flash, :success) == "All set"
    end

    defmodule MalformedTupleRedirectController do
      use Controller

      @impl true
      def authorize do
        %{
          context: %{
            default: fn _action, conn, _params -> %{user: conn.assigns[:current_user]} end
          },
          redirect_path: fn _conn, _params -> {"/legacy/path", "no level"} end,
          action_mappings: %{index: %{default: ~CAP(write)}}
        }
      end
    end

    @tag capture_log: true
    test "raises ArgumentError on malformed redirect_path return value", %{conn: conn} do
      hold(fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        build_conn_with_controller(conn, MalformedTupleRedirectController, :index, current_user: %{id: "user-1"})

      assert_raise ArgumentError, ~r/Invalid redirect_path return value/, fn ->
        ControllerPlug.call(conn, Host)
      end
    end

    defmodule InvalidLevelTupleRedirectController do
      use Controller

      @impl true
      def authorize do
        %{
          context: %{
            default: fn _action, conn, _params -> %{user: conn.assigns[:current_user]} end
          },
          redirect_path: fn _conn, _params -> {"/bad-level", :notice, "Custom message"} end,
          action_mappings: %{index: %{default: ~CAP(write)}}
        }
      end
    end

    @tag capture_log: true
    test "raises ArgumentError on unsupported flash level", %{conn: conn} do
      hold(fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        build_conn_with_controller(conn, InvalidLevelTupleRedirectController, :index, current_user: %{id: "user-1"})

      assert_raise ArgumentError, ~r/Invalid redirect_path return value/, fn ->
        ControllerPlug.call(conn, Host)
      end
    end
  end

  describe "no redirect_path returns 404" do
    defmodule NoRedirectController do
      use Controller

      @impl true
      def authorize do
        %{
          context: %{
            default: fn _action, conn, _params -> %{user: conn.assigns[:current_user]} end
          },
          action_mappings: %{index: %{default: ~CAP(write)}}
        }
      end
    end

    @tag capture_log: true
    test "returns 404 Not Found when no redirect_path", %{conn: conn} do
      hold(fn _context, _user ->
        ~CAP(read)
      end)

      conn = build_conn_with_controller(conn, NoRedirectController, :index, current_user: %{id: "user-1"})

      result = ControllerPlug.call(conn, Host)

      assert result.halted
      assert result.status == 404
      assert result.resp_body == "Not Found"
    end
  end

  describe "JSON denial response" do
    defmodule JSONDenialController do
      use Controller

      @impl true
      def authorize do
        %{
          context: %{
            default: fn _action, conn, _params -> %{user: conn.assigns[:current_user]} end
          },
          denial_response: :json,
          action_mappings: %{show: %{default: ~CAP(write)}}
        }
      end
    end

    @tag capture_log: true
    test "returns the stable API 404 without redirecting or disclosing the resource", %{conn: conn} do
      hold(fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        conn
        |> Map.put(:params, %{"id" => "private-resource"})
        |> build_conn_with_controller(JSONDenialController, :show, current_user: %{id: "user-1"})

      result = ControllerPlug.call(conn, Host)

      assert result.halted
      assert result.status == 404
      assert ["application/json; charset=utf-8"] = Plug.Conn.get_resp_header(result, "content-type")
      assert JSON.decode!(result.resp_body) == %{"error" => "not_found"}
      refute result.resp_body =~ "private-resource"
    end
  end

  describe "a denied request" do
    defmodule DeniedPipeline do
      @moduledoc false
      use Plug.Builder

      plug ControllerPlug, host: Host
      plug :action

      # Stands for the controller action: it runs only when nothing before it halted the connection.
      defp action(conn, _opts), do: assign(conn, :action_ran, true)
    end

    @tag capture_log: true
    test "never reaches the action, an allowed one does", %{conn: conn} do
      hold(fn
        %{user: %{id: "user-1"}}, _user -> ~CAP(read)
        %{user: %{id: "user-2"}}, _user -> ~CAP(write)
      end)

      denied =
        conn
        |> build_conn_with_controller(__MODULE__.JSONDenialController, :show, current_user: %{id: "user-1"})
        |> DeniedPipeline.call([])

      assert denied.status == 404
      refute Map.has_key?(denied.assigns, :action_ran)

      allowed =
        conn
        |> build_conn_with_controller(__MODULE__.JSONDenialController, :show, current_user: %{id: "user-2"})
        |> DeniedPipeline.call([])

      assert allowed.assigns.action_ran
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

      # Answers nothing and does not halt, to show the plug halts regardless.
      @impl Cap.Host
      def deny(kind, conn, details) do
        send(self(), {:denied, kind, details})
        conn
      end
    end

    @tag capture_log: true
    test "is told what was denied, with the door's redirect resolved", %{conn: conn} do
      conn = build_conn_with_controller(conn, __MODULE__.TupleRedirectController, :index, current_user: %{id: "user-1"})

      ControllerPlug.call(conn, RecordingHost)

      assert_received {:denied, :controller_action, details}
      assert details.module == __MODULE__.TupleRedirectController
      assert details.action == :index
      assert details.authorize.action_mappings == %{index: %{default: ~CAP(write)}}
      assert details.redirect == {[to: "/tuple/redirect"], {:error, "Custom controller message"}}
    end

    @tag capture_log: true
    test "gets no redirect for a door without a redirect_path", %{conn: conn} do
      conn = build_conn_with_controller(conn, __MODULE__.NoRedirectController, :index, current_user: %{id: "user-1"})

      ControllerPlug.call(conn, RecordingHost)

      assert_received {:denied, :controller_action, details}
      refute Map.has_key?(details, :redirect)
    end

    defmodule DenialResponseWithRedirectController do
      use Controller

      @impl true
      def authorize do
        %{
          context: %{default: fn _action, _conn, _params -> :context end},
          denial_response: :json,
          redirect_path: fn _conn, _params -> raise "a door with a denial_response is not redirected" end,
          action_mappings: %{show: %{default: ~CAP(write)}}
        }
      end
    end

    @tag capture_log: true
    test "gets no redirect, and the door's redirect_path is not called, when it sets a denial_response", %{conn: conn} do
      conn =
        build_conn_with_controller(conn, DenialResponseWithRedirectController, :show, current_user: %{id: "user-1"})

      ControllerPlug.call(conn, RecordingHost)

      assert_received {:denied, :controller_action, details}
      refute Map.has_key?(details, :redirect)
    end

    @tag capture_log: true
    test "a conn the host did not halt is halted all the same", %{conn: conn} do
      conn = build_conn_with_controller(conn, __MODULE__.NoRedirectController, :index, current_user: %{id: "user-1"})

      assert ControllerPlug.call(conn, RecordingHost).halted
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

    test "an allowed action reports what the principal holds per context", %{conn: conn} do
      hold(fn _context, _user -> ~CAP(read write) end)
      principal = %{id: "user-1"}

      conn = build_conn_with_controller(conn, __MODULE__.SimpleActionController, :index, current_user: principal)
      ControllerPlug.call(conn, Host)

      assert_received {:telemetry, [:cap, :authorize, :allow],
                       %{
                         kind: :controller_action,
                         module: __MODULE__.SimpleActionController,
                         action: :index,
                         capabilities: %{default: capabilities},
                         principal: ^principal
                       }}

      assert capabilities == ~CAP(read write)
    end

    @tag capture_log: true
    test "a denied action reports the door and the principal", %{conn: conn} do
      hold(fn _context, _user -> ~CAP(read) end)
      principal = %{id: "user-1"}

      conn = build_conn_with_controller(conn, __MODULE__.SimpleActionController, :create, current_user: principal)
      ControllerPlug.call(conn, Host)

      assert_received {:telemetry, [:cap, :authorize, :deny],
                       %{
                         kind: :controller_action,
                         module: __MODULE__.SimpleActionController,
                         action: :create,
                         principal: ^principal
                       }}

      refute_received {:telemetry, [:cap, :authorize, :allow], _metadata}
    end

    test "a skipped action reports nothing", %{conn: conn} do
      conn = build_conn_with_controller(conn, __MODULE__.SkipActionController, :health, current_user: %{id: "user-1"})
      ControllerPlug.call(conn, Host)

      refute_received {:telemetry, _event, _metadata}
    end
  end

  describe "context function returns map which is assigned to conn" do
    defmodule AssignMapController do
      use Controller

      @impl true
      def authorize do
        %{
          context: %{
            thing: &fetch_thing/3
          },
          action_mappings: %{show: %{thing: ~CAP(read)}}
        }
      end

      defp fetch_thing(_action, _conn, params) do
        %{id: params["id"], extra_data: "some value"}
      end
    end

    test "assigns all keys from context return map to conn", %{conn: conn} do
      hold(fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        conn
        |> Map.put(:params, %{"id" => "thing-123"})
        |> build_conn_with_controller(AssignMapController, :show, current_user: %{id: "user-1"})

      result = ControllerPlug.call(conn, Host)

      refute result.halted
      assert result.assigns.authz[:thing]
      assert result.assigns.authz[:thing].id == "thing-123"
      assert result.assigns.authz[:thing].extra_data == "some value"
    end
  end

  describe "complete authorization flow" do
    defmodule CompleteControllerExample do
      @moduledoc false
      use Controller

      @impl true
      def authorize do
        %{
          context: %{
            default: fn _action, conn, _params -> %{user: conn.assigns[:current_user]} end,
            item: &fetch_item/3
          },
          redirect_path: "/unauthorized",
          action_mappings: %{
            index: %{default: ~CAP(read)},
            create: %{default: ~CAP(write)},
            show: %{item: ~CAP(read)},
            update: %{item: ~CAP(write)},
            delete: %{item: ~CAP(write)}
          }
        }
      end

      defp fetch_item(_action, _conn, params), do: %{id: params["id"], owner_id: "owner-1", public: false}
    end

    test "regular user can view index", %{conn: conn} do
      hold(fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        build_conn_with_controller(conn, CompleteControllerExample, :index, current_user: %{id: "user-1"})

      result = ControllerPlug.call(conn, Host)

      refute result.halted
    end

    @tag capture_log: true
    test "regular user cannot create new items", %{conn: conn} do
      hold(fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        build_conn_with_controller(conn, CompleteControllerExample, :create, current_user: %{id: "user-1"})

      result = ControllerPlug.call(conn, Host)

      assert result.halted
      assert redirected_to(result) == "/unauthorized"
      assert Phoenix.Flash.get(result.assigns.flash, :error) == @access_denied_flash
    end

    test "owner can view their item", %{conn: conn} do
      hold(fn %{owner_id: "owner-1"}, _user ->
        ~CAP(read write)
      end)

      conn =
        conn
        |> Map.put(:params, %{"id" => "item-123"})
        |> build_conn_with_controller(CompleteControllerExample, :show, current_user: %{id: "owner-1"})

      result = ControllerPlug.call(conn, Host)

      refute result.halted
      assert result.assigns.authz[:item][:id] == "item-123"
    end

    test "owner can update their item", %{conn: conn} do
      hold(fn %{owner_id: "owner-1"}, _user ->
        ~CAP(read write)
      end)

      conn =
        conn
        |> Map.put(:params, %{"id" => "item-123"})
        |> build_conn_with_controller(CompleteControllerExample, :update, current_user: %{id: "owner-1"})

      result = ControllerPlug.call(conn, Host)

      refute result.halted
    end

    @tag capture_log: true
    test "non-owner cannot update item", %{conn: conn} do
      hold(fn %{owner_id: "owner-1"}, _user ->
        ~CAP(read)
      end)

      conn =
        conn
        |> Map.put(:params, %{"id" => "item-123"})
        |> build_conn_with_controller(CompleteControllerExample, :update, current_user: %{id: "other-user"})

      result = ControllerPlug.call(conn, Host)

      assert result.halted
      assert redirected_to(result) == "/unauthorized"
      assert Phoenix.Flash.get(result.assigns.flash, :error) == @access_denied_flash
    end

    @tag capture_log: true
    test "non-owner cannot delete item", %{conn: conn} do
      hold(fn %{owner_id: "owner-1"}, _user ->
        ~CAP(read)
      end)

      conn =
        conn
        |> Map.put(:params, %{"id" => "item-123"})
        |> build_conn_with_controller(CompleteControllerExample, :delete, current_user: %{id: "other-user"})

      result = ControllerPlug.call(conn, Host)

      assert result.halted
      assert redirected_to(result) == "/unauthorized"
    end

    test "user with all capabilities can do everything", %{conn: conn} do
      hold(fn %{owner_id: "owner-1"}, _user ->
        ~CAP(read write)
      end)

      conn =
        conn
        |> Map.put(:params, %{"id" => "item-123"})
        |> build_conn_with_controller(CompleteControllerExample, :delete, current_user: %{id: "admin-1"})

      result = ControllerPlug.call(conn, Host)

      refute result.halted
    end
  end

  describe "config validation errors" do
    defmodule MissingActionMappingsController do
      use Controller

      @impl true
      def authorize do
        %{
          context: %{
            default: fn _action, conn, _params -> %{user: conn.assigns[:current_user]} end
          }
          # action_mappings: missing!
        }
      end
    end

    defmodule MissingMultipleKeysController do
      use Controller

      @impl true
      def authorize do
        %{
          # context: missing!
          # action_mappings: missing!
        }
      end
    end

    test "raises error when action_mappings is missing", %{conn: conn} do
      conn = build_conn_with_controller(conn, MissingActionMappingsController, :index, current_user: %{id: "user-1"})

      expected_error = """
      Missing required authorization config keys :action_mappings in Cap.Controller.PlugTest.MissingActionMappingsController.

      Your authorize/0 callback must return a map with these required keys:

          def authorize do
            %{
              context: %{                    # Required: map of context functions
                default: fn action, conn, params -> ... end
              },
              action_mappings: %{            # Required: action -> capability map
                index: %{example: ~CAP(read)},  # Check `example` context
                show: %{other: ~CAP(read)},     # Check `other` context
                create: :skip                   # Skip authorization
              },
              redirect_path: ~p"/"           # Optional: path to redirect on access denial
            }
          end
      """

      assert_raise ArgumentError, expected_error, fn ->
        ControllerPlug.call(conn, Host)
      end
    end

    test "raises error listing all missing keys when multiple are missing", %{conn: conn} do
      conn = build_conn_with_controller(conn, MissingMultipleKeysController, :index, current_user: %{id: "user-1"})

      expected_error = """
      Missing required authorization config keys :context, :action_mappings in Cap.Controller.PlugTest.MissingMultipleKeysController.

      Your authorize/0 callback must return a map with these required keys:

          def authorize do
            %{
              context: %{                    # Required: map of context functions
                default: fn action, conn, params -> ... end
              },
              action_mappings: %{            # Required: action -> capability map
                index: %{example: ~CAP(read)},  # Check `example` context
                show: %{other: ~CAP(read)},     # Check `other` context
                create: :skip                   # Skip authorization
              },
              redirect_path: ~p"/"           # Optional: path to redirect on access denial
            }
          end
      """

      assert_raise ArgumentError, expected_error, fn ->
        ControllerPlug.call(conn, Host)
      end
    end
  end

  describe "compile-time validation" do
    test "validates controller action mappings against controller actions in route table" do
      controller_module = Module.concat(__MODULE__, "TestController")

      msg =
        ~r/No required capabilities defined for controller action :index in Cap.Controller.PlugTest.TestController/

      assert_raise ArgumentError, msg, fn ->
        defmodule TestRouter do
          use Phoenix.Router

          get "/", controller_module, :index
        end

        defmodule TestController do
          @moduledoc false
          use Phoenix.Controller, formats: [:html]
          use Cap.Controller, host: Host, router: Cap.Controller.PlugTest.TestRouter

          @impl true
          def authorize do
            %{}
          end

          def index(conn, _params), do: conn
        end
      end
    end

    test "skips the route check without a router" do
      defmodule UnroutedController do
        @moduledoc false
        use Controller

        @impl true
        def authorize do
          %{context: %{}, action_mappings: %{}}
        end

        def index(conn, _params), do: conn
      end

      assert UnroutedController.authorize() == %{context: %{}, action_mappings: %{}}
    end

    test "raises when the host is left out" do
      assert_raise ArgumentError, ~r/use Cap.Controller needs the application's Cap.Host module/, fn ->
        defmodule HostlessController do
          @moduledoc false
          use Phoenix.Controller, formats: [:html]
          use Cap.Controller

          def authorize, do: %{context: %{}, action_mappings: %{index: :skip}}
        end
      end
    end

    test "raises when the router is neither named nor declined" do
      error =
        assert_raise ArgumentError, fn ->
          defmodule RouterlessController do
            @moduledoc false
            use Phoenix.Controller, formats: [:html]
            use Cap.Controller, host: Host

            def authorize, do: %{context: %{}, action_mappings: %{index: :skip}}
          end
        end

      assert error.message =~ "use Cap.Controller needs to know the router"
      assert error.message =~ "router: MyAppWeb.Router"
      assert error.message =~ "router: false"
    end

    test "raises when using unknown ~CAP capability" do
      assert_raise ArgumentError, ~r/unknown capability "delete"/, fn ->
        defmodule TestController2 do
          @moduledoc false
          use Controller

          @impl true
          def authorize do
            %{
              context: %{
                default: fn _action, _conn, _params -> %{} end
              },
              action_mappings: %{
                index: %{default: ~CAP(delete)}
              }
            }
          end

          def index(conn, _params), do: conn
        end
      end
    end

    test "raises when action_mappings contains a bare capability" do
      msg =
        ~r/Invalid bare capability :read in context :default of :index in Cap.Controller.PlugTest.TestController3/

      assert_raise ArgumentError, msg, fn ->
        defmodule TestController3 do
          @moduledoc false
          use Controller

          @impl true
          def authorize do
            %{
              context: %{
                default: fn _action, _conn, _params -> %{} end
              },
              action_mappings: %{
                index: %{default: [:read]}
              }
            }
          end

          def index(conn, _params), do: conn
        end
      end
    end

    test "raises when action_mappings references undefined context key" do
      expected_error = """
      Missing context function for :resource in :context in Cap.Controller.PlugTest.TestController4.

      To fix this, add :resource in the :context authorize/0 callback:

        context: %{
          resource: &my_context_function/3
        }
      """

      assert_raise ArgumentError, expected_error, fn ->
        defmodule TestController4 do
          @moduledoc false
          use Controller

          @impl true
          def authorize do
            %{
              context: %{
                default: fn _action, _conn, _params -> %{} end
              },
              action_mappings: %{
                show: %{resource: ~CAP(read)}
              }
            }
          end

          def show(conn, _params), do: conn
        end
      end
    end

    test "validates context must be a map for controllers" do
      expected_error = """
      Missing or invalid :context in Cap.Controller.PlugTest.TestController5.

      :context must be a map of context functions when :action_mappings is present.

      To fix this, add :context in your authorize/0 callback:

          context: %{
            default: &my_context_function/3
          }
      """

      assert_raise ArgumentError, expected_error, fn ->
        defmodule TestController5 do
          @moduledoc false
          use Controller

          @impl true
          def authorize do
            %{
              context: :not_a_map,
              action_mappings: %{
                index: %{default: ~CAP(read)}
              }
            }
          end

          def index(conn, _params), do: conn
        end
      end
    end
  end

  describe "init/1" do
    test "returns the host" do
      assert ControllerPlug.init(host: Host) == Host
    end

    test "raises without a host" do
      assert_raise ArgumentError, ~r/Cap.Controller.Plug needs the application's Cap.Host module/, fn ->
        ControllerPlug.init([])
      end
    end
  end
end
