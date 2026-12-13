defmodule Cap.Registry do
  @moduledoc """
  Declares the capabilities an application knows and generates the `~CAP`
  sigil that validates against them at compile time.

      defmodule MyApp.Capabilities do
        use Cap.Registry, capabilities: [:view_posts, :manage_posts]
      end

  The using module gets:

    * `sigil_CAP/2`: `~CAP(view_posts manage_posts)` expands to a list of
      `Cap.Capability` structs, one per space-separated name, and raises an
      `ArgumentError` while compiling the caller when a name is not declared.
      The list is a compile-time literal, so the sigil also works in a
      pattern;
    * `capabilities/0`: the declared names.

  Modules that write capabilities import the sigil:

      import MyApp.Capabilities, only: [sigil_CAP: 2]

  Every module that uses the sigil depends on the registry at compile time, so
  keep the registry module free of references to the rest of the application:
  a registry that depends on application code recompiles all of its callers
  whenever that code changes.
  """

  @doc false
  defmacro __using__(opts) do
    quote bind_quoted: [opts: opts] do
      @cap_registry_capabilities Cap.Registry.__validate__!(Keyword.fetch!(opts, :capabilities))

      @doc "The capabilities this registry declares."
      @spec capabilities() :: [atom()]
      def capabilities, do: @cap_registry_capabilities

      @doc """
      Expands space-separated capability names to a list of `Cap.Capability`
      structs. An undeclared name fails the caller's compilation.
      """
      defmacro sigil_CAP({:<<>>, _meta, [names]}, []) do
        Cap.Registry.__expand__(names, @cap_registry_capabilities)
      end
    end
  end

  @doc false
  @spec __validate__!(term()) :: [atom()]
  def __validate__!(capabilities) do
    if not (is_list(capabilities) and Enum.all?(capabilities, &is_atom/1)) do
      raise ArgumentError, "Cap.Registry expects :capabilities to be a list of atoms, got: #{inspect(capabilities)}"
    end

    case Enum.uniq(capabilities -- Enum.uniq(capabilities)) do
      [] ->
        capabilities

      duplicates ->
        raise ArgumentError,
              "Cap.Registry capabilities declared more than once: #{Enum.map_join(duplicates, ", ", &inspect/1)}"
    end
  end

  @doc false
  @spec __expand__(String.t(), [atom()]) :: Macro.t()
  def __expand__(names, declared) do
    by_name = Map.new(declared, &{Atom.to_string(&1), &1})

    capabilities =
      for name <- String.split(names) do
        case by_name do
          %{^name => capability} -> capability
          _unknown -> raise ArgumentError, "unknown capability \"#{name}\""
        end
      end

    # Requiring nothing is never what a `~CAP()` means: an empty list passes
    # every check, so it would open whatever it guards.
    if capabilities == [] do
      raise ArgumentError, "~CAP needs at least one capability"
    end

    # A literal list of structs: nothing to build at runtime, and the sigil
    # reads the same in a pattern as in an expression.
    capabilities |> Enum.map(&%Cap.Capability{name: &1}) |> Macro.escape()
  end
end
