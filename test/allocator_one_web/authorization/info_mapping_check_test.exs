defmodule AllocatorOneWeb.Authorization.InfoMappingCheckTest do
  @moduledoc false
  # IO-26512: a LiveView's own `handle_info/2` needs an `info_mapping` wherever `authorize/0`
  # sits in the module, because without one the authorization hook lets every message through.
  use ExUnit.Case, async: true

  @missing_mapping ~r/No required `:info_mapping` defined for `handle_info` implementation in/

  test "a handle_info above authorize/0 without an info_mapping fails the build" do
    assert_raise ArgumentError, @missing_mapping, fn ->
      defmodule HandleInfoAboveAuthorize do
        @moduledoc false
        use AllocatorOneWeb, :live_view

        def handle_info(_msg, socket), do: {:noreply, socket}

        @impl true
        def authorize, do: %{redirect_path: "/"}
      end
    end
  end

  test "a handle_info below authorize/0 without an info_mapping fails the build" do
    assert_raise ArgumentError, @missing_mapping, fn ->
      defmodule HandleInfoBelowAuthorize do
        @moduledoc false
        use AllocatorOneWeb, :live_view

        @impl true
        def authorize, do: %{redirect_path: "/"}

        def handle_info(_msg, socket), do: {:noreply, socket}
      end
    end
  end

  test "a handle_info above authorize/0 compiles with an info_mapping" do
    {:module, module, _, _} =
      defmodule HandleInfoAboveWithMapping do
        @moduledoc false
        use AllocatorOneWeb, :live_view

        def handle_info(_msg, socket), do: {:noreply, socket}

        @impl true
        def authorize do
          %{redirect_path: "/", info_context: %{default: &info_context/2}, info_mapping: &info_mapping/1}
        end

        defp info_context(_socket, _msg), do: nil
        defp info_mapping(_msg), do: :skip
      end

    assert function_exported?(module, :handle_info, 2)
  end

  describe "a clause a use macro injects for a message a global hook halts" do
    test "compiles without an info_mapping when it carries the exemption marker" do
      {:module, module, _, _} =
        defmodule ExemptInjectedClause do
          @moduledoc false
          use AllocatorOneWeb, :live_view

          @_auth_info_exempt true
          def handle_info({:injected, _}, socket), do: {:noreply, socket}

          @impl true
          def authorize, do: %{redirect_path: "/"}
        end

      assert function_exported?(module, :handle_info, 2)
    end

    test "does not exempt the module's own handle_info after it" do
      assert_raise ArgumentError, @missing_mapping, fn ->
        defmodule OwnClauseAfterExemptClause do
          @moduledoc false
          use AllocatorOneWeb, :live_view

          @_auth_info_exempt true
          def handle_info({:injected, _}, socket), do: {:noreply, socket}

          def handle_info(_msg, socket), do: {:noreply, socket}

          @impl true
          def authorize, do: %{redirect_path: "/"}
        end
      end
    end

    test "without the marker the same clause fails the build" do
      assert_raise ArgumentError, @missing_mapping, fn ->
        defmodule InjectedClauseWithoutMarker do
          @moduledoc false
          use AllocatorOneWeb, :live_view

          def handle_info({:injected, _}, socket), do: {:noreply, socket}

          @impl true
          def authorize, do: %{redirect_path: "/"}
        end
      end
    end
  end
end
