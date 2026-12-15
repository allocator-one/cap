defmodule Cap.CompileTimeValidation.KnownKeysTest.Registry do
  @moduledoc false
  use Cap.Registry, capabilities: [:read, :write]
end

defmodule Cap.CompileTimeValidation.KnownKeysTest.Host do
  @moduledoc false
  use Cap.Host

  @impl Cap.Host
  def principal(_conn_or_socket), do: nil

  @impl Cap.Host
  def capabilities(_context, _principal), do: []
end

defmodule Cap.CompileTimeValidation.KnownKeysTest.Door do
  @moduledoc false
  defmacro __using__(:controller) do
    quote do
      use Phoenix.Controller, formats: [:html]
      use Cap.Controller, host: Cap.CompileTimeValidation.KnownKeysTest.Host, router: false

      import Cap.CompileTimeValidation.KnownKeysTest.Registry, only: [sigil_CAP: 2]
    end
  end

  defmacro __using__(:live_view) do
    quote do
      use Phoenix.LiveView
      use Cap.LiveView, host: Cap.CompileTimeValidation.KnownKeysTest.Host, router: false

      import Cap.CompileTimeValidation.KnownKeysTest.Registry, only: [sigil_CAP: 2]
    end
  end

  defmacro __using__(:live_component) do
    quote do
      use Phoenix.LiveComponent
      use Cap.LiveComponent, host: Cap.CompileTimeValidation.KnownKeysTest.Host

      import Cap.CompileTimeValidation.KnownKeysTest.Registry, only: [sigil_CAP: 2]
    end
  end
end

defmodule Cap.CompileTimeValidation.KnownKeysTest do
  # A key of `authorize/0` that Cap does not know is a typo of one it does:
  # the door would compile and the option would do nothing.
  use ExUnit.Case, async: true

  alias Cap.CompileTimeValidation
  alias Cap.CompileTimeValidation.KnownKeysTest.Door
  alias Cap.CompileTimeValidation.KnownKeysTest.Host

  defmodule FullController do
    @moduledoc false
    use Door, :controller

    @impl Cap.Controller
    def authorize do
      %{
        context: %{default: fn _conn, _action, _params -> %{} end},
        action_mappings: %{index: %{default: ~CAP(read)}},
        redirect_path: "/",
        denial_response: :json,
        assigns_key: :authz,
        authorized_action: fn conn, _action, _params, _contexts -> conn end
      }
    end
  end

  test "a controller with a mistyped key fails to compile, and the error names the key meant" do
    error =
      assert_raise ArgumentError, fn ->
        defmodule MistypedController do
          @moduledoc false
          use Door, :controller

          @impl Cap.Controller
          def authorize do
            %{
              context: %{default: fn _conn, _action, _params -> %{} end},
              action_mappings: %{index: %{default: ~CAP(read)}},
              authorized_actoin: fn conn, _action, _params, _contexts -> conn end
            }
          end
        end
      end

    assert error.message =~ "Unknown key :authorized_actoin in authorize/0 of #{inspect(__MODULE__)}.MistypedController"
    assert error.message =~ "Did you mean :authorized_action?"
    assert error.message =~ ":action_mappings"
  end

  test "a LiveView with a mistyped key fails to compile" do
    error =
      assert_raise ArgumentError, fn ->
        defmodule MistypedView do
          @moduledoc false
          use Door, :live_view

          @impl Cap.LiveView
          def authorize do
            %{
              redirect_path: "/",
              event_context: %{default: fn _socket, _params -> %{} end},
              event_mapings: %{"save" => %{default: ~CAP(write)}}
            }
          end
        end
      end

    assert error.message =~ "Unknown key :event_mapings in authorize/0 of #{inspect(__MODULE__)}.MistypedView"
    assert error.message =~ "Did you mean :event_mappings?"
  end

  test "a LiveComponent accepts only its own keys, not a LiveView's" do
    error =
      assert_raise ArgumentError, fn ->
        defmodule MistypedComponent do
          @moduledoc false
          use Door, :live_component

          @impl Cap.LiveComponent
          def authorize do
            %{
              event_context: %{default: fn _socket, _params -> %{} end},
              event_mappings: %{},
              redirect_path: "/"
            }
          end
        end
      end

    assert error.message =~ "Unknown key :redirect_path in authorize/0 of #{inspect(__MODULE__)}.MistypedComponent"
    assert error.message =~ ":event_context, :event_mappings"
  end

  test "a door that uses every key of its kind compiles" do
    assert function_exported?(FullController, :authorize, 0)
  end

  test "a key nothing like a known one is reported without a guess" do
    defmodule StrangeController do
      @moduledoc false
      def authorize, do: %{context: %{}, action_mappings: %{}, zzz: true}
    end

    error =
      assert_raise ArgumentError, fn ->
        CompileTimeValidation.validate_controller(StrangeController, nil, Host)
      end

    assert error.message =~ "Unknown key :zzz"
    refute error.message =~ "Did you mean"

    defmodule TupleKeyController do
      @moduledoc false
      def authorize, do: %{{:event, "save"} => true, context: %{}, action_mappings: %{}}
    end

    assert_raise ArgumentError, ~r/Unknown key {:event, "save"}/, fn ->
      CompileTimeValidation.validate_controller(TupleKeyController, nil, Host)
    end
  end
end
