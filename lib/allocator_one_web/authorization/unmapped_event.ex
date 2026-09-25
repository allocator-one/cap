defmodule AllocatorOneWeb.Authorization.UnmappedEvent do
  @moduledoc """
  Raised when a LiveView or LiveComponent receives an event its `authorize/0`
  callback does not map.

  `AllocatorOne.SentryHook` groups on `module` and `event`, so each unmapped
  event gets its own Sentry issue.
  """
  defexception [:module, :event, :message]

  @type t :: %__MODULE__{module: module() | nil, event: String.t(), message: String.t()}
end
