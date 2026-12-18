defmodule Cap.MixProject do
  use Mix.Project

  @version "0.1.1"
  @source_url "https://github.com/allocator-one/cap"

  def project do
    [
      app: :cap,
      version: @version,
      elixir: "~> 1.18",
      elixirc_paths: ["lib"],
      compilers: [:phoenix_live_view] ++ Mix.compilers(),
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      aliases: aliases(),
      description: "Capability-based authorization for Phoenix controllers, LiveViews and LiveComponents",
      name: "Cap",
      source_url: @source_url,
      homepage_url: @source_url,
      docs: docs(),
      package: package()
    ]
  end

  def application do
    [extra_applications: [:logger]]
  end

  defp deps do
    [
      {:phoenix, "~> 1.8"},
      {:phoenix_live_view, "~> 1.2"},
      {:plug, "~> 1.16"},
      {:telemetry, "~> 1.0"},
      # Only for `Cap.Credo.NoCatchAllInfoMapping`, which is defined where
      # Credo is loaded. Optional and in every environment: an application
      # compiles its dependencies without their `:only` dependencies, so an
      # `only: [:dev, :test]` here would let Cap compile before the
      # application's Credo and leave the check undefined.
      {:credo, "~> 1.7", runtime: false, optional: true},
      {:catalyst, "~> 1.0", only: :dev, runtime: false},
      {:ex_doc, ">= 0.0.0", only: :dev, runtime: false}
    ]
  end

  defp aliases do
    []
  end

  defp docs do
    [
      main: "readme",
      source_ref: "v#{@version}",
      canonical: "https://hexdocs.pm/cap",
      extras: [
        "README.md",
        "guides/getting_started.md",
        "guides/controllers.md",
        "guides/live_views.md",
        "guides/live_components.md",
        "guides/testing.md",
        "guides/security.md",
        "CHANGELOG.md"
      ],
      groups_for_extras: [Guides: ~r{^guides/}]
    ]
  end

  # Cap is not published to Hex yet. The licence is decided before it is, and
  # `licenses` and the `LICENSE` file are added then.
  defp package do
    [
      name: :cap,
      maintainers: ["Allocator One"],
      licenses: [],
      files: [".formatter.exs", "mix.exs", "lib", "guides", "README.md", "CHANGELOG.md", "LICENSE*"],
      links: %{"Source" => @source_url}
    ]
  end
end
