defmodule Cap.DeferredCapability do
  @moduledoc """
  A capability whose holding is decided by a predicate that runs only when the
  capability is checked.

  Never built directly: use `Cap.deferred/2`.
  """

  @type t :: %__MODULE__{name: atom(), satisfied?: (-> boolean())}

  defstruct [:name, :satisfied?]
end
