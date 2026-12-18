defmodule Cap.MixProject do
  use Mix.Project

  # Cap's own project file. While Cap lives inside an application's
  # repository it sits here, beside the library, and `mix cap.standalone`
  # builds Cap with it to prove the library needs nothing of that
  # application. In Cap's own repository it is the root `mix.exs`.
  def project do
    [
      app: :cap,
      version: "0.1.0-dev",
      elixir: "~> 1.18",
      elixirc_paths: ["lib"],
      compilers: [:phoenix_live_view] ++ Mix.compilers(),
      start_permanent: Mix.env() == :prod,
      deps: deps()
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
      # Credo is loaded.
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false, optional: true}
    ]
  end
end
