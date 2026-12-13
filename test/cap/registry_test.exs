defmodule Cap.RegistryTest.Registry do
  @moduledoc false
  use Cap.Registry, capabilities: [:read, :write, :manage_items]
end

defmodule Cap.RegistryTest do
  use ExUnit.Case, async: true

  alias Cap.Capability
  alias Cap.RegistryTest.Registry

  describe "capabilities/0" do
    test "returns the declared capabilities in order" do
      assert Registry.capabilities() == [:read, :write, :manage_items]
    end
  end

  describe "sigil_CAP/2" do
    import Registry, only: [sigil_CAP: 2]

    test "expands one name to a list with one capability" do
      assert ~CAP(read) == [%Capability{name: :read}]
    end

    test "expands space-separated names in order" do
      assert ~CAP(manage_items read) == [%Capability{name: :manage_items}, %Capability{name: :read}]
    end

    test "is a literal, so it matches in a pattern" do
      assert ~CAP(read write) = [%Capability{name: :read}, %Capability{name: :write}]
    end

    test "an empty sigil fails compilation" do
      code = """
      import #{inspect(Registry)}, only: [sigil_CAP: 2]
      ~CAP()
      """

      assert_raise ArgumentError, "~CAP needs at least one capability", fn -> Code.compile_string(code) end
    end

    test "an unknown name fails compilation" do
      code = """
      import #{inspect(Registry)}, only: [sigil_CAP: 2]
      ~CAP(read delete)
      """

      assert_raise ArgumentError, ~s(unknown capability "delete"), fn -> Code.compile_string(code) end
    end
  end

  describe "use Cap.Registry" do
    test "refuses a list that is not atoms" do
      code = """
      defmodule Cap.RegistryTest.NotAtoms do
        use Cap.Registry, capabilities: [:read, "write"]
      end
      """

      assert_raise ArgumentError, ~r/expects :capabilities to be a list of atoms/, fn -> Code.compile_string(code) end
    end

    test "refuses a capability declared twice" do
      code = """
      defmodule Cap.RegistryTest.Duplicate do
        use Cap.Registry, capabilities: [:read, :write, :read]
      end
      """

      assert_raise ArgumentError, ~r/declared more than once: :read/, fn -> Code.compile_string(code) end
    end
  end
end
