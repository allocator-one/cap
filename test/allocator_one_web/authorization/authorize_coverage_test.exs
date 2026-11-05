defmodule AllocatorOneWeb.Authorization.AuthorizeCoverageTest do
  @moduledoc """
  Every routed LiveView and controller, and every LiveComponent that handles
  events, declares `authorize/0`, or is listed in
  `AllocatorOneWeb.Authorization.AuthorizeExceptions` with why it may not.

  Without `authorize/0` the capability hooks and plug enforce nothing
  (`docs/rules/authorization.md`), so a page anyone signed in can reach does
  whatever its handlers allow. Modules are read from their compiled BEAM
  files, never loaded, so the sweep stays fast on a cold CI partition.
  """
  use ExUnit.Case, async: true

  alias AllocatorOneWeb.Authorization.AuthorizeExceptions

  # A new LiveView, controller or component anywhere can trip it, so every
  # scoped PR run includes it.
  @moduletag :guard

  @router AllocatorOneWeb.Router

  # Every failure message points at these, so a PR author knows what to edit and read.
  @exceptions_dir "test/support/authorization/authorize_exceptions"
  @coverage_rule "docs/rules/authorization.md#coverage-guard"

  setup_all do
    %{beams: beams(), exceptions: AuthorizeExceptions.all()}
  end

  test "every routed LiveView declares authorize/0 or is a listed exception", ctx do
    views = routed_live_views()
    assert AllocatorOneWeb.Auth.RevertPrimaryEmailLive in views

    unlisted = unlisted(views, ctx)

    assert unlisted == [],
           "Give these routed LiveViews authorize/0, or list them with a category and reason in an area file of #{@exceptions_dir}. #{see_rule()}: #{inspect(unlisted)}"
  end

  test "every routed controller declares authorize/0 or is a listed exception", ctx do
    controllers = routed_controllers(ctx.beams)
    assert AllocatorOneWeb.UserSessionController in controllers

    unlisted = unlisted(controllers, ctx)

    assert unlisted == [],
           "Give these routed controllers authorize/0, or list them with a category and reason in an area file of #{@exceptions_dir}. #{see_rule()}: #{inspect(unlisted)}"
  end

  test "every LiveComponent that handles events declares authorize/0 or is a listed exception", ctx do
    components = event_components(ctx.beams)
    assert AllocatorOneWeb.Components.UI.NotificationMenu in components

    unlisted = unlisted(components, ctx)

    assert unlisted == [],
           "Give these LiveComponents authorize/0, or list them with a category and reason in an area file of #{@exceptions_dir}. #{see_rule()}: #{inspect(unlisted)}"
  end

  test "every exception is still needed", ctx do
    covered = MapSet.new(routed_live_views() ++ routed_controllers(ctx.beams) ++ event_components(ctx.beams))

    stale =
      for {module, _exception} <- ctx.exceptions,
          not MapSet.member?(covered, module) or authorize?(module, ctx.beams),
          do: module

    assert stale == [],
           "These modules declare authorize/0 now, or are no longer routed. Remove their entries from the area files of #{@exceptions_dir}. #{see_rule()}: #{inspect(Enum.sort(stale))}"
  end

  test "every exception has a known category and a reason", ctx do
    for {module, exception} <- ctx.exceptions do
      assert AuthorizeExceptions.valid?(exception),
             "Give #{inspect(module)} a known category and a reason (a :gap names its issue) in an area file of #{@exceptions_dir}. #{see_rule()}: #{inspect(exception)}"
    end
  end

  test "the exceptions directory named in failure messages holds the area files" do
    assert [_ | _] = Path.wildcard(Path.join(@exceptions_dir, "*.exs"))
  end

  defp unlisted(modules, ctx) do
    modules
    |> Enum.reject(&(authorize?(&1, ctx.beams) or Map.has_key?(ctx.exceptions, &1)))
    |> Enum.sort()
  end

  defp see_rule, do: "See #{@coverage_rule}"

  defp routed_live_views do
    for %{metadata: %{phoenix_live_view: {view, _action, _opts, _session}}} <- @router.__routes__(),
        uniq: true,
        do: view
  end

  # Route plugs that are Phoenix controllers; forwarded routers and asset
  # plugs are not.
  defp routed_controllers(beams) do
    for %{plug: plug, metadata: metadata} <- @router.__routes__(),
        not Map.has_key?(metadata, :phoenix_live_view),
        controller?(plug, beams),
        uniq: true,
        do: plug
  end

  # A LiveComponent compiled from test/support is a test host, not product
  # code anyone can reach.
  defp event_components(beams) do
    for {module, %{behaviours: behaviours, exports: exports, source: source}} <- beams,
        Phoenix.LiveComponent in behaviours,
        {:handle_event, 3} in exports,
        not String.contains?(source, "/test/support/"),
        do: module
  end

  defp controller?(module, beams), do: {:action, 2} in exports(module, beams)

  defp authorize?(module, beams), do: {:authorize, 0} in exports(module, beams)

  # A dependency's module (Oban's dashboard, LiveDashboard) has no beam in
  # this app's ebin; it is looked up on the code path.
  defp exports(module, beams) do
    case Map.fetch(beams, module) do
      {:ok, %{exports: exports}} -> exports
      :error -> dependency_exports(module)
    end
  end

  defp dependency_exports(module) do
    case :code.which(module) do
      path when is_list(path) -> path |> beam_info() |> elem(1) |> Map.fetch!(:exports)
      _not_found -> []
    end
  end

  defp beams do
    :allocator_one
    |> :code.lib_dir()
    |> Path.join("ebin/*.beam")
    |> Path.wildcard()
    |> Map.new(fn path -> path |> String.to_charlist() |> beam_info() end)
  end

  defp beam_info(path) when is_list(path) do
    {:ok, {module, chunks}} = :beam_lib.chunks(path, [:exports, :attributes, :compile_info])

    {module,
     %{
       exports: Keyword.fetch!(chunks, :exports),
       behaviours: chunks |> Keyword.fetch!(:attributes) |> Keyword.get_values(:behaviour) |> List.flatten(),
       source: chunks |> Keyword.fetch!(:compile_info) |> Keyword.get(:source, ~c"") |> List.to_string()
     }}
  end
end
