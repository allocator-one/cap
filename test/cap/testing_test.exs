defmodule Cap.TestingTest.AuthorizedLive do
  @moduledoc false
  use Phoenix.LiveView

  def authorize, do: %{}
  def render(assigns), do: ~H""
end

defmodule Cap.TestingTest.OpenLive do
  @moduledoc false
  use Phoenix.LiveView

  def render(assigns), do: ~H""
end

defmodule Cap.TestingTest.AuthorizedController do
  @moduledoc false
  use Phoenix.Controller, formats: [:html]

  def authorize, do: %{}
  def index(conn, _params), do: conn
end

defmodule Cap.TestingTest.OpenController do
  @moduledoc false
  use Phoenix.Controller, formats: [:html]

  def index(conn, _params), do: conn
end

defmodule Cap.TestingTest.AssetPlug do
  @moduledoc false
  def init(opts), do: opts
  def call(conn, _opts), do: conn
end

defmodule Cap.TestingTest.Router do
  @moduledoc false
  use Phoenix.Router

  import Phoenix.LiveView.Router

  scope "/", Cap.TestingTest do
    live "/authorized", AuthorizedLive
    live "/open", OpenLive
    live "/open/:id", OpenLive, :show
    get "/authorized-items", AuthorizedController, :index
    get "/open-items", OpenController, :index
    get "/asset", AssetPlug, :index
  end
end

defmodule Cap.TestingTest do
  use ExUnit.Case, async: true

  alias Cap.TestingTest.AssetPlug
  alias Cap.TestingTest.AuthorizedController
  alias Cap.TestingTest.AuthorizedLive
  alias Cap.TestingTest.OpenController
  alias Cap.TestingTest.OpenLive
  alias Cap.TestingTest.Router

  # Any application without doors of its own: the routed test modules are
  # compiled in memory and found there.
  @otp_app :telemetry

  test "lists the routed LiveViews and controllers, and those without authorize/0" do
    coverage = Cap.Testing.authorize_coverage(Router, otp_app: @otp_app)

    assert coverage.live_views == %{all: [AuthorizedLive, OpenLive], unlisted: [OpenLive]}
    assert coverage.controllers == %{all: [AuthorizedController, OpenController], unlisted: [OpenController]}
    assert coverage.components == %{all: [], unlisted: []}
    assert coverage.stale == []
    refute AssetPlug in coverage.controllers.all
  end

  test "an exception is not unlisted, in any of the forms exceptions take" do
    for exceptions <- [
          [OpenLive, OpenController],
          MapSet.new([OpenLive, OpenController]),
          %{OpenLive => {:public, "why"}, OpenController => {:public, "why"}}
        ] do
      coverage = Cap.Testing.authorize_coverage(Router, otp_app: @otp_app, exceptions: exceptions)

      assert coverage.live_views.unlisted == []
      assert coverage.controllers.unlisted == []
      assert coverage.stale == []
    end
  end

  test "an exception that declares authorize/0 now, or is no longer a door, is stale" do
    coverage =
      Cap.Testing.authorize_coverage(Router, otp_app: @otp_app, exceptions: [AuthorizedLive, AssetPlug, OpenLive])

    assert coverage.stale == [AssetPlug, AuthorizedLive]
  end
end
