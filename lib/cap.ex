defmodule Cap do
  @moduledoc """
  Capability-based authorization for Phoenix applications.

  A capability (`Cap.Capability`) names one kind of thing a principal may do
  in a context. The application declares the capabilities it knows in a
  registry (`Cap.Registry`), writes them with the registry's `~CAP` sigil, and
  decides which ones a principal holds in a context. This module holds the
  checks over a list of held capabilities.
  """

  alias Cap.Capability
  alias Cap.DeferredCapability

  @typedoc "The capabilities a principal holds in one context."
  @type capabilities :: [Capability.t() | DeferredCapability.t()]

  @doc """
  Defers the given capabilities behind a predicate.

  The predicate runs only if and when one of the capabilities is checked, so an
  expensive decision (a database read, say) costs nothing on requests that
  never ask for it.

  Both the `~CAP` sigil and this function return lists, and the held
  capabilities checked by `has_capability?/2` are one flat list, so join them:

      ~CAP(view_posts) ++
        Cap.deferred(~CAP(manage_post), fn -> Posts.author?(post, user) end)
  """
  @spec deferred([Capability.t()], (-> boolean())) :: [DeferredCapability.t()]
  def deferred(capabilities, predicate) when is_list(capabilities) and is_function(predicate, 0) do
    Enum.map(capabilities, fn %Capability{name: name} -> %DeferredCapability{name: name, satisfied?: predicate} end)
  end

  @doc """
  Whether the capability is among the held ones. Given a list, whether every
  capability in it is held.

  A held `Cap.DeferredCapability` counts only when its predicate returns
  exactly `true`; any other result, truthy or not, means not held.
  """
  @spec has_capability?(Capability.t() | [Capability.t()], capabilities()) :: boolean()
  def has_capability?(%Capability{name: name}, held) do
    case Enum.find(held, &(&1.name == name)) do
      nil -> false
      %Capability{} -> true
      # Fail closed: only `true` grants. A predicate that returns anything else
      # (an error tuple, a record, `nil`) holds nothing.
      %DeferredCapability{satisfied?: satisfied?} -> satisfied?.() == true
    end
  end

  def has_capability?(capabilities, held) when is_list(capabilities) do
    Enum.all?(capabilities, &has_capability?(&1, held))
  end
end
