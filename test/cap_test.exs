defmodule CapTest do
  use ExUnit.Case, async: true

  alias Cap.Capability
  alias Cap.DeferredCapability

  defp cap(name), do: %Capability{name: name}

  describe "has_capability?/2" do
    test "is true for a held capability and false for one not held" do
      held = [cap(:read)]

      assert Cap.has_capability?(cap(:read), held)
      refute Cap.has_capability?(cap(:write), held)
    end

    test "a list is held only when every capability in it is held" do
      held = [cap(:read), cap(:write)]

      assert Cap.has_capability?([cap(:read), cap(:write)], held)
      refute Cap.has_capability?([cap(:read), cap(:manage)], held)
    end

    test "a deferred capability is held when its predicate says so" do
      assert Cap.has_capability?(cap(:read), Cap.deferred([cap(:read)], fn -> true end))
      refute Cap.has_capability?(cap(:read), Cap.deferred([cap(:read)], fn -> false end))
    end
  end

  describe "has_capability?/2 with a predicate that does not return a boolean" do
    for result <- [nil, :ok, {:error, :timeout}, "yes", 1] do
      test "holds nothing when the predicate returns #{inspect(result)}" do
        held = Cap.deferred([cap(:read)], fn -> unquote(Macro.escape(result)) end)

        assert Cap.has_capability?(cap(:read), held) == false
        assert Cap.has_capability?([cap(:read)], held) == false
      end
    end
  end

  describe "deferred/2" do
    test "wraps each capability with the predicate" do
      predicate = fn -> true end

      assert [%DeferredCapability{name: :read, satisfied?: ^predicate}, %DeferredCapability{name: :write}] =
               Cap.deferred([cap(:read), cap(:write)], predicate)
    end

    test "runs the predicate only when that capability is checked" do
      test_pid = self()

      held =
        [cap(:read)] ++
          Cap.deferred([cap(:write)], fn ->
            send(test_pid, :checked)
            true
          end)

      assert Cap.has_capability?(cap(:read), held)
      refute_received :checked

      assert Cap.has_capability?(cap(:write), held)
      assert_received :checked
    end
  end
end
