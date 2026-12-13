defmodule Cap.Testing do
  @moduledoc """
  Test helpers for an application that authorizes with Cap.

  A door without `authorize/0` is not checked at all: the plug and the hooks
  pass it through. `authorize_coverage/2` finds those doors, so an
  application can keep a test that fails when a new one appears:

      test "every door declares authorize/0 or is a listed exception" do
        coverage = Cap.Testing.authorize_coverage(MyAppWeb.Router, otp_app: :my_app, exceptions: @exceptions)

        assert coverage.live_views.unlisted == []
        assert coverage.controllers.unlisted == []
        assert coverage.components.unlisted == []
        assert coverage.stale == []
      end
  """

  @typedoc "The doors of one kind: all of them, and those neither authorized nor excepted."
  @type doors :: %{all: [module()], unlisted: [module()]}

  @type coverage :: %{
          live_views: doors(),
          controllers: doors(),
          components: doors(),
          stale: [module()]
        }

  @doc """
  Which of the application's doors declare `authorize/0`.

  The doors are the LiveViews and the controllers `router` routes to, and
  every LiveComponent of the application that handles events. Modules are
  read from their compiled BEAM files and never loaded, so the sweep is fast
  even in a cold test run.

  ## Options

  - `otp_app` - Required. The application whose compiled modules are read.
    A routed module from a dependency is looked up on the code path.
  - `exceptions` - The modules that may go without `authorize/0`: a list, a
    `MapSet`, or a map keyed by module. Defaults to none.
  - `ignore_sources` - A LiveComponent compiled from a source path that
    contains one of these strings is not a door. Defaults to
    `["/test/support/"]`: a component there is a test host nobody can reach.

  ## Result

  For `:live_views`, `:controllers` and `:components`, `:all` lists the doors
  and `:unlisted` those that neither declare `authorize/0` nor are an
  exception. `:stale` lists the exceptions no longer needed: a module that
  declares `authorize/0` now, or is no longer a door. Every list is sorted.
  """
  @spec authorize_coverage(module(), keyword()) :: coverage()
  def authorize_coverage(router, opts) do
    otp_app = Keyword.fetch!(opts, :otp_app)
    exceptions = opts |> Keyword.get(:exceptions, []) |> exception_set()
    ignore_sources = Keyword.get(opts, :ignore_sources, ["/test/support/"])

    beams = beams(otp_app)
    routes = Phoenix.Router.routes(router)

    live_views = routed_live_views(routes)
    controllers = routed_controllers(routes, beams)
    components = event_components(beams, ignore_sources)

    doors = MapSet.new(live_views ++ controllers ++ components)

    stale =
      for module <- exceptions,
          not MapSet.member?(doors, module) or authorize?(module, beams),
          do: module

    %{
      live_views: doors(live_views, exceptions, beams),
      controllers: doors(controllers, exceptions, beams),
      components: doors(components, exceptions, beams),
      stale: Enum.sort(stale)
    }
  end

  defp exception_set(%MapSet{} = exceptions), do: exceptions
  defp exception_set(%{} = exceptions), do: exceptions |> Map.keys() |> MapSet.new()
  defp exception_set(exceptions) when is_list(exceptions), do: MapSet.new(exceptions)

  defp doors(modules, exceptions, beams) do
    unlisted = Enum.reject(modules, &(authorize?(&1, beams) or MapSet.member?(exceptions, &1)))

    %{all: Enum.sort(modules), unlisted: Enum.sort(unlisted)}
  end

  defp routed_live_views(routes) do
    for %{metadata: %{phoenix_live_view: {view, _action, _opts, _session}}} <- routes,
        uniq: true,
        do: view
  end

  # Route plugs that are Phoenix controllers; forwarded routers and asset
  # plugs are not.
  defp routed_controllers(routes, beams) do
    for %{plug: plug, metadata: metadata} <- routes,
        not Map.has_key?(metadata, :phoenix_live_view),
        controller?(plug, beams),
        uniq: true,
        do: plug
  end

  defp event_components(beams, ignore_sources) do
    for {module, %{behaviours: behaviours, exports: exports, source: source}} <- beams,
        Phoenix.LiveComponent in behaviours,
        {:handle_event, 3} in exports,
        not String.contains?(source, ignore_sources),
        do: module
  end

  defp controller?(module, beams), do: {:action, 2} in exports(module, beams)

  defp authorize?(module, beams), do: {:authorize, 0} in exports(module, beams)

  # A dependency's module (a dashboard a router forwards to, say) has no beam
  # in the application's ebin; it is looked up on the code path.
  defp exports(module, beams) do
    case Map.fetch(beams, module) do
      {:ok, %{exports: exports}} -> exports
      :error -> dependency_exports(module)
    end
  end

  # A module compiled in memory (one a test defines) has no file either; it is
  # loaded already, so its exports are asked of the module itself.
  defp dependency_exports(module) do
    case :code.which(module) do
      [_ | _] = path -> path |> beam_info() |> elem(1) |> Map.fetch!(:exports)
      _no_file -> if :erlang.module_loaded(module), do: module.module_info(:exports), else: []
    end
  end

  defp beams(otp_app) do
    otp_app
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
