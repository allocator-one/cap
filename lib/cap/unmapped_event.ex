defmodule Cap.UnmappedEvent do
  @moduledoc """
  Raised when a LiveView or LiveComponent receives an event its `authorize/0`
  does not map.

  It carries the `module` and the `event`, so an error tracker can group on
  them and give each unmapped event its own issue.
  """
  defexception [:module, :event, :message]

  @type t :: %__MODULE__{module: module() | nil, event: String.t(), message: String.t()}
end
