defmodule AllocatorOneWeb.Authorization.ControllerPlugTest do
  @moduledoc false
  # What the application adds to `Cap.Controller.Plug`: how its host renders
  # each denial, the denial log and Sentry context its telemetry handler
  # writes, its router in compile-time validation, and its principal. The
  # plug's own behaviour is tested in `test/cap/controller/plug_test.exs`.
  #
  # This module mutates application env for the capabilities adapter.
  # Keep it synchronous to avoid leaking adapter state across async tests.
  use AllocatorOneWeb.ConnCase, async: false

  import AllocatorOne.AccountsFixtures, only: [scope_fixture: 1]
  import AllocatorOne.Authorization.Cap, only: [sigil_CAP: 2]
  import ExUnit.CaptureLog
  import Mox

  alias AllocatorOne.Accounts.Scope
  alias AllocatorOne.Accounts.User
  alias AllocatorOne.Authorization.Capabilities.Mock, as: CapabilitiesMock
  alias AllocatorOneWeb.Authorization.ControllerPlug

  setup do
    Application.put_env(:allocator_one, :authorization_capabilities_adapter, CapabilitiesMock)

    on_exit(fn ->
      Application.delete_env(:allocator_one, :authorization_capabilities_adapter)
    end)
  end

  # Flash messages
  @access_denied_flash "You are not authorized to access this page"

  # Test helpers

  defp build_conn_with_controller(conn, controller_module, action, assigns) do
    conn =
      conn
      |> Phoenix.ConnTest.init_test_session(%{})
      |> Plug.Conn.fetch_session()
      |> Phoenix.Controller.fetch_flash([])
      |> Plug.Conn.put_private(:phoenix_controller, controller_module)
      |> Plug.Conn.put_private(:phoenix_action, action)

    Enum.reduce(assigns, conn, fn {key, value}, acc ->
      Plug.Conn.assign(acc, key, value)
    end)
  end

  describe "redirect with a flash" do
    defmodule SimpleActionController do
      use AllocatorOneWeb, :controller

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

    @tag capture_log: true
    test "denies access when user lacks required capabilities", %{conn: conn} do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read)
      end)

      conn = build_conn_with_controller(conn, SimpleActionController, :create, current_user: %User{id: "user-1"})

      result = ControllerPlug.call(conn, [])

      assert result.halted
      assert redirected_to(result) == "/"
      assert Phoenix.Flash.get(result.assigns.flash, :error) == @access_denied_flash
    end

    @tag capture_log: true
    test "denies access for unauthenticated users (nil user)", %{conn: conn} do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, %Scope{kind: :anonymous} ->
        []
      end)

      conn = build_conn_with_controller(conn, SimpleActionController, :index, current_user: nil)

      result = ControllerPlug.call(conn, [])

      assert result.halted
      assert redirected_to(result) == "/"
      assert Phoenix.Flash.get(result.assigns.flash, :error) == @access_denied_flash
    end
  end

  describe "redirect_path returning a {path, level, message} tuple" do
    defmodule TupleRedirectController do
      use AllocatorOneWeb, :controller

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
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read)
      end)

      conn = build_conn_with_controller(conn, TupleRedirectController, :index, current_user: %User{id: "user-1"})

      result = ControllerPlug.call(conn, [])

      assert result.halted
      assert redirected_to(result) == "/tuple/redirect"
      assert Phoenix.Flash.get(result.assigns.flash, :error) == "Custom controller message"
    end
  end

  describe "no redirect_path returns 404" do
    defmodule NoRedirectController do
      use AllocatorOneWeb, :controller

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
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read)
      end)

      conn = build_conn_with_controller(conn, NoRedirectController, :index, current_user: %User{id: "user-1"})

      result = ControllerPlug.call(conn, [])

      assert result.halted
      assert result.status == 404
      assert result.resp_body == "Not Found"
    end
  end

  describe "JSON denial response" do
    defmodule JSONDenialController do
      use AllocatorOneWeb, :controller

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
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        conn
        |> Map.put(:params, %{"id" => "private-resource"})
        |> build_conn_with_controller(JSONDenialController, :show, current_user: %User{id: "user-1"})

      result = ControllerPlug.call(conn, [])

      assert result.halted
      assert result.status == 404
      assert ["application/json; charset=utf-8"] = Plug.Conn.get_resp_header(result, "content-type")
      assert JSON.decode!(result.resp_body) == %{"error" => "not_found"}
      refute result.resp_body =~ "private-resource"
    end
  end

  # A product API door whose denial must read as a record that is not there: the API's own error
  # envelope as a 404, the one its missing records answer with, so that an insider who lacks the
  # right cannot tell a record that exists from one that does not.
  describe "JSON envelope denial response" do
    defmodule JSONEnvelopeDenialController do
      use AllocatorOneWeb, :controller

      @impl true
      def authorize do
        %{
          context: %{
            default: fn _action, conn, _params -> %{user: conn.assigns[:current_user]} end
          },
          denial_response: {:json, :not_found_envelope},
          action_mappings: %{show: %{default: ~CAP(write)}}
        }
      end
    end

    @tag capture_log: true
    test "answers with the API's not-found envelope, as a missing record does", %{conn: conn} do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        conn
        |> Map.put(:params, %{"id" => "private-resource"})
        |> build_conn_with_controller(JSONEnvelopeDenialController, :show, current_user: %User{id: "user-1"})

      result = ControllerPlug.call(conn, [])

      assert result.halted
      assert result.status == 404
      assert ["application/json; charset=utf-8"] = Plug.Conn.get_resp_header(result, "content-type")
      assert %{"error" => "not_found", "message" => "Not found"} = JSON.decode!(result.resp_body)
      refute result.resp_body =~ "private-resource"
    end

    defmodule JSONEnvelopePipeline do
      @moduledoc false
      use Plug.Builder

      plug ControllerPlug
      plug :action

      # Stands for the controller action: it runs only when nothing before it halted the connection.
      defp action(conn, _opts), do: assign(conn, :action_ran, true)
    end

    @tag capture_log: true
    test "a denied request never reaches the action, an allowed one does", %{conn: conn} do
      expect(CapabilitiesMock, :get_user_capabilities, 2, fn
        %{user: %User{id: "user-1"}}, _user -> ~CAP(read)
        %{user: %User{id: "user-2"}}, _user -> ~CAP(write)
      end)

      denied =
        conn
        |> build_conn_with_controller(JSONEnvelopeDenialController, :show, current_user: %User{id: "user-1"})
        |> JSONEnvelopePipeline.call([])

      assert denied.status == 404
      refute Map.has_key?(denied.assigns, :action_ran)

      allowed =
        conn
        |> build_conn_with_controller(JSONEnvelopeDenialController, :show, current_user: %User{id: "user-2"})
        |> JSONEnvelopePipeline.call([])

      assert allowed.assigns.action_ran
    end
  end

  # An API whose contract answers unknown and forbidden records alike with 403
  # (the iOS data room API, IO-18395).
  describe "JSON forbidden denial response" do
    defmodule JSONForbiddenDenialController do
      use AllocatorOneWeb, :controller

      @impl true
      def authorize do
        %{
          context: %{
            default: fn _action, conn, _params -> %{user: conn.assigns[:current_user]} end
          },
          denial_response: {:json, :forbidden},
          action_mappings: %{show: %{default: ~CAP(write)}}
        }
      end
    end

    @tag capture_log: true
    test "returns the API's JSON 403 without redirecting or disclosing the resource", %{conn: conn} do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        conn
        |> Map.put(:params, %{"id" => "private-resource"})
        |> build_conn_with_controller(JSONForbiddenDenialController, :show, current_user: %User{id: "user-1"})

      result = ControllerPlug.call(conn, [])

      assert result.halted
      assert result.status == 403
      assert ["application/json; charset=utf-8"] = Plug.Conn.get_resp_header(result, "content-type")
      assert %{"error" => "forbidden"} = JSON.decode!(result.resp_body)
      refute result.resp_body =~ "private-resource"
    end
  end

  describe "denial log" do
    defmodule CompleteControllerExample do
      @moduledoc false
      use AllocatorOneWeb, :controller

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

    test "regular user cannot create new items", %{conn: conn} do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        build_conn_with_controller(conn, CompleteControllerExample, :create,
          current_scope: scope_fixture(%User{id: "user-1"})
        )

      log =
        capture_log(fn ->
          result = ControllerPlug.call(conn, [])

          assert result.halted
          assert redirected_to(result) == "/unauthorized"
          assert Phoenix.Flash.get(result.assigns.flash, :error) == @access_denied_flash
        end)

      assert log =~ "Authorization denied for controller action"
      assert log =~ "denied_action=create"
      assert log =~ "denied_module="
      assert log =~ "user_id=user-1"
    end
  end

  describe "telemetry handler" do
    # Telemetry detaches a handler that raises, which would end the denial log for the node.
    test "ignores a decision it has no clause for" do
      assert AllocatorOneWeb.Authorization.Telemetry.handle_event(
               [:cap, :authorize, :deny],
               %{},
               %{kind: :unknown_door, module: __MODULE__, principal: nil},
               nil
             ) == :ok
    end
  end

  describe "Sentry context" do
    test "an allowed action records the capabilities the user holds", %{conn: conn} do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user -> ~CAP(write read) end)

      conn =
        build_conn_with_controller(conn, __MODULE__.SimpleActionController, :index, current_user: %User{id: "user-1"})

      refute ControllerPlug.call(conn, []).halted

      assert %{extra: %{capabilities: [:read, :write]}} = Sentry.Context.get_all()
    end
  end

  describe "compile-time validation" do
    test "validates controller action mappings against controller actions in route table" do
      Application.put_env(:allocator_one, :test_authorization_router, Module.concat(__MODULE__, "TestRouter"))

      on_exit(fn ->
        Application.delete_env(:allocator_one, :test_authorization_router)
      end)

      controller_module = Module.concat(__MODULE__, "TestController")

      msg =
        ~r/No required capabilities defined for controller action :index in AllocatorOneWeb.Authorization.ControllerPlugTest.TestController/

      assert_raise ArgumentError, msg, fn ->
        defmodule TestRouter do
          use AllocatorOneWeb, :router

          Phoenix.Router.get("/", controller_module, :index)
        end

        defmodule TestController do
          @moduledoc false
          use AllocatorOneWeb, :controller

          @impl true
          def authorize do
            %{}
          end

          def index(conn, _params), do: conn
        end
      end
    end
  end

  describe "principal" do
    test "hands the conn's current_scope to the capabilities adapter", %{conn: conn} do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, %Scope{user: %User{id: "user-1"}} -> ~CAP(read) end)

      conn =
        build_conn_with_controller(conn, __MODULE__.SimpleActionController, :index,
          current_scope: scope_fixture(%User{id: "user-1"})
        )

      refute ControllerPlug.call(conn, []).halted
    end

    test "falls back to current_user while a conn has no current_scope assign", %{conn: conn} do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, %Scope{user: %User{id: "user-1"}} -> ~CAP(read) end)

      conn =
        build_conn_with_controller(conn, __MODULE__.SimpleActionController, :index, current_user: %User{id: "user-1"})

      refute ControllerPlug.call(conn, []).halted
    end

    test "an explicit nil current_scope is a visitor even when current_user is assigned", %{conn: conn} do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, %Scope{kind: :anonymous} -> ~CAP(read) end)

      conn =
        build_conn_with_controller(conn, __MODULE__.SimpleActionController, :index,
          current_scope: nil,
          current_user: %User{id: "user-1"}
        )

      refute ControllerPlug.call(conn, []).halted
    end
  end
end
