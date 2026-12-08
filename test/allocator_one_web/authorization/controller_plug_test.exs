defmodule AllocatorOneWeb.Authorization.ControllerPlugTest do
  @moduledoc false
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

  # Test fixtures

  defmodule TestResource do
    @moduledoc false
    defstruct [:id, :owner_id, :public]
  end

  # Flash messages
  @access_denied_flash "You are not authorized to access this page"

  # Test helpers

  defp build_conn_with_controller(conn, controller_module, action, assigns \\ []) do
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

  describe "call/2 when controller does not define authorize/0" do
    defmodule ControllerWithoutAuthorize do
      @moduledoc false
    end

    test "continues without authorization", %{conn: conn} do
      conn = build_conn_with_controller(conn, ControllerWithoutAuthorize, :index)
      result = ControllerPlug.call(conn, [])

      refute result.halted
    end
  end

  describe "action_mappings with simple capabilities" do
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

    test "allows access when user has required capabilities", %{conn: conn} do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read)
      end)

      conn = build_conn_with_controller(conn, SimpleActionController, :index, current_user: %User{id: "user-1"})

      result = ControllerPlug.call(conn, [])

      refute result.halted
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

    test "raises error when action is not in mappings", %{conn: conn} do
      conn = build_conn_with_controller(conn, SimpleActionController, :update, current_user: %User{id: "user-1"})

      expected_error = """
      No authorization mapping for action :update in AllocatorOneWeb.Authorization.ControllerPlugTest.SimpleActionController.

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
        ControllerPlug.call(conn, [])
      end
    end
  end

  describe "action_mappings with :skip" do
    defmodule SkipActionController do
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
            health: :skip
          }
        }
      end
    end

    test "skips authorization when action mapping is :skip", %{conn: conn} do
      conn = build_conn_with_controller(conn, SkipActionController, :health, current_user: %User{id: "user-1"})

      result = ControllerPlug.call(conn, [])

      refute result.halted
    end
  end

  describe "action_mappings with resource context" do
    defmodule FetcherController do
      use AllocatorOneWeb, :controller

      alias AllocatorOneWeb.Authorization.ControllerPlugTest.TestResource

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
      expect(CapabilitiesMock, :get_user_capabilities, fn %TestResource{owner_id: "user-123"}, _user ->
        ~CAP(read)
      end)

      conn =
        conn
        |> Map.put(:params, %{"id" => "resource-1"})
        |> build_conn_with_controller(FetcherController, :show, current_user: %User{id: "user-123"})

      result = ControllerPlug.call(conn, [])

      refute result.halted
      assert result.assigns.authz[:resource]
      assert result.assigns.authz[:resource].id == "resource-1"
    end

    @tag capture_log: true
    test "fetches resource and denies access when user lacks required capabilities", %{conn: conn} do
      expect(CapabilitiesMock, :get_user_capabilities, fn %TestResource{}, _user ->
        ~CAP(read)
      end)

      conn =
        conn
        |> Map.put(:params, %{"id" => "resource-1"})
        |> build_conn_with_controller(FetcherController, :update, current_user: %User{id: "other-user"})

      result = ControllerPlug.call(conn, [])

      assert result.halted
      assert redirected_to(result) == "/"
      assert Phoenix.Flash.get(result.assigns.flash, :error) == @access_denied_flash
    end
  end

  describe "redirect_path configuration" do
    defmodule CustomRedirectController do
      use AllocatorOneWeb, :controller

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
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read)
      end)

      conn = build_conn_with_controller(conn, CustomRedirectController, :index, current_user: %User{id: "user-1"})

      result = ControllerPlug.call(conn, [])

      assert result.halted
      assert redirected_to(result) == "/custom/redirect"
      assert Phoenix.Flash.get(result.assigns.flash, :error) == @access_denied_flash
    end

    defmodule FunctionStringRedirectController do
      use AllocatorOneWeb, :controller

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
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        build_conn_with_controller(conn, FunctionStringRedirectController, :index, current_user: %User{id: "user-1"})

      result = ControllerPlug.call(conn, [])

      assert result.halted
      assert redirected_to(result) == "/fn-string/redirect"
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

    defmodule ZeroArityTupleRedirectController do
      use AllocatorOneWeb, :controller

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
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        build_conn_with_controller(conn, ZeroArityTupleRedirectController, :index, current_user: %User{id: "user-1"})

      result = ControllerPlug.call(conn, [])

      assert result.halted
      assert redirected_to(result) == "/zero-arity/redirect"
      assert Phoenix.Flash.get(result.assigns.flash, :error) == "Zero arity controller message"
    end

    defmodule ExternalTupleRedirectController do
      use AllocatorOneWeb, :controller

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
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        build_conn_with_controller(conn, ExternalTupleRedirectController, :index, current_user: %User{id: "user-1"})

      result = ControllerPlug.call(conn, [])

      assert result.halted
      assert redirected_to(result) == "https://example.com/external"
      assert Phoenix.Flash.get(result.assigns.flash, :error) == "External custom message"
    end

    defmodule InfoLevelTupleRedirectController do
      use AllocatorOneWeb, :controller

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
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        build_conn_with_controller(conn, InfoLevelTupleRedirectController, :index, current_user: %User{id: "user-1"})

      result = ControllerPlug.call(conn, [])

      assert result.halted
      assert redirected_to(result) == "/info/redirect"
      assert Phoenix.Flash.get(result.assigns.flash, :info) == "Helpful guidance"
      refute Phoenix.Flash.get(result.assigns.flash, :error)
    end

    defmodule WarningLevelTupleRedirectController do
      use AllocatorOneWeb, :controller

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
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        build_conn_with_controller(conn, WarningLevelTupleRedirectController, :index, current_user: %User{id: "user-1"})

      result = ControllerPlug.call(conn, [])

      assert result.halted
      assert redirected_to(result) == "/warning/redirect"
      assert Phoenix.Flash.get(result.assigns.flash, :warning) == "Heads up"
    end

    defmodule SuccessLevelTupleRedirectController do
      use AllocatorOneWeb, :controller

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
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        build_conn_with_controller(conn, SuccessLevelTupleRedirectController, :index, current_user: %User{id: "user-1"})

      result = ControllerPlug.call(conn, [])

      assert result.halted
      assert redirected_to(result) == "/success/redirect"
      assert Phoenix.Flash.get(result.assigns.flash, :success) == "All set"
    end

    defmodule MalformedTupleRedirectController do
      use AllocatorOneWeb, :controller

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
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        build_conn_with_controller(conn, MalformedTupleRedirectController, :index, current_user: %User{id: "user-1"})

      assert_raise ArgumentError, ~r/Invalid redirect_path return value/, fn ->
        ControllerPlug.call(conn, [])
      end
    end

    defmodule InvalidLevelTupleRedirectController do
      use AllocatorOneWeb, :controller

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
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        build_conn_with_controller(conn, InvalidLevelTupleRedirectController, :index, current_user: %User{id: "user-1"})

      assert_raise ArgumentError, ~r/Invalid redirect_path return value/, fn ->
        ControllerPlug.call(conn, [])
      end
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

  describe "context function returns map which is assigned to conn" do
    defmodule AssignMapController do
      use AllocatorOneWeb, :controller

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
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        conn
        |> Map.put(:params, %{"id" => "thing-123"})
        |> build_conn_with_controller(AssignMapController, :show, current_user: %User{id: "user-1"})

      result = ControllerPlug.call(conn, [])

      refute result.halted
      assert result.assigns.authz[:thing]
      assert result.assigns.authz[:thing].id == "thing-123"
      assert result.assigns.authz[:thing].extra_data == "some value"
    end
  end

  describe "complete authorization flow" do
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

    test "regular user can view index", %{conn: conn} do
      expect(CapabilitiesMock, :get_user_capabilities, fn _context, _user ->
        ~CAP(read)
      end)

      conn =
        build_conn_with_controller(conn, CompleteControllerExample, :index, current_user: %User{id: "user-1"})

      result = ControllerPlug.call(conn, [])

      refute result.halted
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

    test "owner can view their item", %{conn: conn} do
      expect(CapabilitiesMock, :get_user_capabilities, fn %{owner_id: "owner-1"}, _user ->
        ~CAP(read write)
      end)

      conn =
        conn
        |> Map.put(:params, %{"id" => "item-123"})
        |> build_conn_with_controller(CompleteControllerExample, :show, current_user: %User{id: "owner-1"})

      result = ControllerPlug.call(conn, [])

      refute result.halted
      assert result.assigns.authz[:item][:id] == "item-123"
    end

    test "owner can update their item", %{conn: conn} do
      expect(CapabilitiesMock, :get_user_capabilities, fn %{owner_id: "owner-1"}, _user ->
        ~CAP(read write)
      end)

      conn =
        conn
        |> Map.put(:params, %{"id" => "item-123"})
        |> build_conn_with_controller(CompleteControllerExample, :update, current_user: %User{id: "owner-1"})

      result = ControllerPlug.call(conn, [])

      refute result.halted
    end

    @tag capture_log: true
    test "non-owner cannot update item", %{conn: conn} do
      expect(CapabilitiesMock, :get_user_capabilities, fn %{owner_id: "owner-1"}, _user ->
        ~CAP(read)
      end)

      conn =
        conn
        |> Map.put(:params, %{"id" => "item-123"})
        |> build_conn_with_controller(CompleteControllerExample, :update, current_user: %User{id: "other-user"})

      result = ControllerPlug.call(conn, [])

      assert result.halted
      assert redirected_to(result) == "/unauthorized"
      assert Phoenix.Flash.get(result.assigns.flash, :error) == @access_denied_flash
    end

    @tag capture_log: true
    test "non-owner cannot delete item", %{conn: conn} do
      expect(CapabilitiesMock, :get_user_capabilities, fn %{owner_id: "owner-1"}, _user ->
        ~CAP(read)
      end)

      conn =
        conn
        |> Map.put(:params, %{"id" => "item-123"})
        |> build_conn_with_controller(CompleteControllerExample, :delete, current_user: %User{id: "other-user"})

      result = ControllerPlug.call(conn, [])

      assert result.halted
      assert redirected_to(result) == "/unauthorized"
    end

    test "user with all capabilities can do everything", %{conn: conn} do
      expect(CapabilitiesMock, :get_user_capabilities, fn %{owner_id: "owner-1"}, _user ->
        ~CAP(read write)
      end)

      conn =
        conn
        |> Map.put(:params, %{"id" => "item-123"})
        |> build_conn_with_controller(CompleteControllerExample, :delete, current_user: %User{id: "admin-1"})

      result = ControllerPlug.call(conn, [])

      refute result.halted
    end
  end

  describe "config validation errors" do
    defmodule MissingActionMappingsController do
      use AllocatorOneWeb, :controller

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
      use AllocatorOneWeb, :controller

      @impl true
      def authorize do
        %{
          # context: missing!
          # action_mappings: missing!
        }
      end
    end

    test "raises error when action_mappings is missing", %{conn: conn} do
      conn = build_conn_with_controller(conn, MissingActionMappingsController, :index, current_user: %User{id: "user-1"})

      expected_error = """
      Missing required authorization config keys :action_mappings in AllocatorOneWeb.Authorization.ControllerPlugTest.MissingActionMappingsController.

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
        ControllerPlug.call(conn, [])
      end
    end

    test "raises error listing all missing keys when multiple are missing", %{conn: conn} do
      conn = build_conn_with_controller(conn, MissingMultipleKeysController, :index, current_user: %User{id: "user-1"})

      expected_error = """
      Missing required authorization config keys :context, :action_mappings in AllocatorOneWeb.Authorization.ControllerPlugTest.MissingMultipleKeysController.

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
        ControllerPlug.call(conn, [])
      end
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

    test "raises when using unknown ~CAP capability" do
      assert_raise ArgumentError, ~r/unknown capability "delete"/, fn ->
        defmodule TestController2 do
          @moduledoc false
          use AllocatorOneWeb, :controller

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
        ~r/Invalid bare capability :read in context :default of :index in AllocatorOneWeb.Authorization.ControllerPlugTest.TestController3/

      assert_raise ArgumentError, msg, fn ->
        defmodule TestController3 do
          @moduledoc false
          use AllocatorOneWeb, :controller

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
      Missing context function for :resource in :context in AllocatorOneWeb.Authorization.ControllerPlugTest.TestController4.

      To fix this, add :resource in the :context authorize/0 callback:

        context: %{
          resource: &my_context_function/3
        }
      """

      assert_raise ArgumentError, expected_error, fn ->
        defmodule TestController4 do
          @moduledoc false
          use AllocatorOneWeb, :controller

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
      Missing or invalid :context in AllocatorOneWeb.Authorization.ControllerPlugTest.TestController5.

      :context must be a map of context functions when :action_mappings is present.

      To fix this, add :context in your authorize/0 callback:

          context: %{
            default: &my_context_function/3
          }
      """

      assert_raise ArgumentError, expected_error, fn ->
        defmodule TestController5 do
          @moduledoc false
          use AllocatorOneWeb, :controller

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
