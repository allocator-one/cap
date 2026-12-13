defmodule Cap.Capability do
  @moduledoc """
  One capability: the right to do one kind of thing in a context.

  Capabilities are written with the `~CAP` sigil of the application's
  registry (see `Cap.Registry`), which checks every name at compile time.
  Application code does not build this struct by hand.
  """

  @type t :: %__MODULE__{name: atom()}

  defstruct [:name]
end
