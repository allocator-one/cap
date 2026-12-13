defmodule AllocatorOneWeb.Authorization.AuthorizeCoverageTest do
  @moduledoc """
  Every routed LiveView and controller, and every LiveComponent that handles
  events, declares `authorize/0`, or is listed in
  `AllocatorOneWeb.Authorization.AuthorizeExceptions` with why it may not.

  Without `authorize/0` the capability hooks and plug enforce nothing
  (`docs/rules/authorization.md`), so a page anyone signed in can reach does
  whatever its handlers allow. `Cap.Testing.authorize_coverage/2` finds the
  doors; the exceptions and what a failure tells its author are this
  application's.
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
    exceptions = AuthorizeExceptions.all()

    %{
      exceptions: exceptions,
      coverage: Cap.Testing.authorize_coverage(@router, otp_app: :allocator_one, exceptions: exceptions)
    }
  end

  test "every routed LiveView declares authorize/0 or is a listed exception", %{coverage: %{live_views: views}} do
    assert AllocatorOneWeb.Auth.RevertPrimaryEmailLive in views.all

    assert views.unlisted == [],
           "Give these routed LiveViews authorize/0, or list them with a category and reason in an area file of #{@exceptions_dir}. #{see_rule()}: #{inspect(views.unlisted)}"
  end

  test "every routed controller declares authorize/0 or is a listed exception", %{coverage: %{controllers: controllers}} do
    assert AllocatorOneWeb.UserSessionController in controllers.all

    assert controllers.unlisted == [],
           "Give these routed controllers authorize/0, or list them with a category and reason in an area file of #{@exceptions_dir}. #{see_rule()}: #{inspect(controllers.unlisted)}"
  end

  test "every LiveComponent that handles events declares authorize/0 or is a listed exception",
       %{coverage: %{components: components}} do
    assert AllocatorOneWeb.Components.UI.NotificationMenu in components.all

    assert components.unlisted == [],
           "Give these LiveComponents authorize/0, or list them with a category and reason in an area file of #{@exceptions_dir}. #{see_rule()}: #{inspect(components.unlisted)}"
  end

  test "every exception is still needed", %{coverage: %{stale: stale}} do
    assert stale == [],
           "These modules declare authorize/0 now, or are no longer routed. Remove their entries from the area files of #{@exceptions_dir}. #{see_rule()}: #{inspect(stale)}"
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

  defp see_rule, do: "See #{@coverage_rule}"
end
