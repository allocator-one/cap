defmodule Cap.AuthorizerTest.Host do
  @moduledoc false
  @behaviour Cap.Host

  alias Cap.Capability

  @impl Cap.Host
  def principal(%{assigns: assigns}), do: assigns[:principal]

  # The principal is the list of capability names it holds in every context,
  # or a map of context to names. A `:lazy` context defers `:read` behind a
  # message to the principal, which is then a pid.
  @impl Cap.Host
  def capabilities(:lazy, pid) when is_pid(pid) do
    Cap.deferred([%Capability{name: :read}], fn ->
      send(pid, :predicate_ran)
      true
    end)
  end

  def capabilities(context, %{} = by_context), do: by_context |> Map.get(context, []) |> Enum.map(&%Capability{name: &1})
  def capabilities(_context, names) when is_list(names), do: Enum.map(names, &%Capability{name: &1})
  def capabilities(_context, nil), do: []
end

defmodule Cap.AuthorizerTest.Authorized do
  @moduledoc false
  def authorize, do: %{context: %{}, action_mappings: %{index: :skip}}
end

defmodule Cap.AuthorizerTest do
  use ExUnit.Case, async: true

  alias Cap.Authorizer
  alias Cap.AuthorizerTest.Authorized
  alias Cap.AuthorizerTest.Host
  alias Cap.Capability

  defp cap(name), do: %Capability{name: name}

  describe "fetch_authorized_context/5" do
    test "returns each loaded context and what the principal holds in it" do
      required = %{org: [cap(:read)], post: [cap(:read), cap(:write)]}
      context_fns = %{org: fn prefix -> {prefix, :org} end, post: fn prefix -> {prefix, :post} end}

      assert {:ok, contexts, held} =
               Authorizer.fetch_authorized_context(Host, [:read, :write], required, context_fns, [:loaded])

      assert contexts == %{org: {:loaded, :org}, post: {:loaded, :post}}
      assert held == %{org: [cap(:read), cap(:write)], post: [cap(:read), cap(:write)]}
    end

    test "is unauthorized when the principal lacks one capability in one context" do
      required = %{org: [cap(:read)], post: [cap(:write)]}
      context_fns = %{org: fn -> :org end, post: fn -> :post end}
      principal = %{org: [:read], post: [:read]}

      assert Authorizer.fetch_authorized_context(Host, principal, required, context_fns, []) == {:error, :unauthorized}
    end

    test "asks the host about each context separately" do
      required = %{org: [cap(:read)], post: [cap(:write)]}
      context_fns = %{org: fn -> :org end, post: fn -> :post end}
      principal = %{org: [:read], post: [:write]}

      assert {:ok, _contexts, held} = Authorizer.fetch_authorized_context(Host, principal, required, context_fns, [])
      assert held == %{org: [cap(:read)], post: [cap(:write)]}
    end

    test "passes a visitor's nil principal to the host" do
      assert Authorizer.fetch_authorized_context(Host, nil, %{org: [cap(:read)]}, %{org: fn -> :org end}, []) ==
               {:error, :unauthorized}
    end

    test "names the context key that has no loader" do
      assert Authorizer.fetch_authorized_context(Host, [:read], %{post: [cap(:read)]}, %{org: fn -> :org end}, []) ==
               {:error, :missing_context, :post}
    end

    test "loads a context key mapped to no capabilities, whose loader is its own access rule" do
      required = %{org: [cap(:read)], post: []}
      context_fns = %{org: fn -> :org end, post: fn -> :post end}

      assert {:ok, %{org: :org, post: :post}, %{post: _held}} =
               Authorizer.fetch_authorized_context(Host, [:read], required, context_fns, [])
    end

    test "a key mapped to no capabilities is still unauthorized when another key lacks one" do
      required = %{org: [cap(:read)], post: []}
      context_fns = %{org: fn -> :org end, post: fn -> :post end}

      assert Authorizer.fetch_authorized_context(Host, nil, required, context_fns, []) == {:error, :unauthorized}
    end

    test "refuses an empty requirement instead of passing it" do
      assert Authorizer.fetch_authorized_context(Host, [:read], %{}, %{org: fn -> :org end}, []) ==
               {:error, :missing_required_capabilities}
    end

    test "is unauthorized for a requirement that is not a map" do
      assert Authorizer.fetch_authorized_context(Host, [:read], :skip, %{}, []) == {:error, :unauthorized}
    end

    test "runs a deferred predicate only for a capability the door requires" do
      context_fns = %{lazy: fn -> :lazy end}

      assert {:error, :unauthorized} =
               Authorizer.fetch_authorized_context(Host, self(), %{lazy: [cap(:write)]}, context_fns, [])

      refute_received :predicate_ran

      assert {:ok, _contexts, _held} =
               Authorizer.fetch_authorized_context(Host, self(), %{lazy: [cap(:read)]}, context_fns, [])

      assert_received :predicate_ran
    end
  end

  describe "authorize_config/1" do
    test "returns the module's authorize/0 map" do
      assert Authorizer.authorize_config(Authorized) == %{context: %{}, action_mappings: %{index: :skip}}
    end

    test "is nil for a module without authorize/0 and for one that does not exist" do
      assert Authorizer.authorize_config(Host) == nil
      assert Authorizer.authorize_config(Cap.AuthorizerTest.Missing) == nil
    end
  end

  describe "redirect_opts/2" do
    test "a path redirects within the application, with no flash of its own" do
      assert Authorizer.redirect_opts("/posts", []) == {[to: "/posts"], nil}
    end

    test "a path with a host redirects externally" do
      assert Authorizer.redirect_opts("https://example.test/posts", []) == {[external: "https://example.test/posts"], nil}
    end

    test "calls a function of two arguments with the given arguments, and one of none without" do
      assert Authorizer.redirect_opts(fn :socket, %{"id" => id} -> "/posts/#{id}" end, [:socket, %{"id" => "7"}]) ==
               {[to: "/posts/7"], nil}

      assert Authorizer.redirect_opts(fn -> "/posts" end, [:socket, %{}]) == {[to: "/posts"], nil}
    end

    test "a path with a level and a message carries its flash" do
      assert Authorizer.redirect_opts({"/posts", :info, "Sign in first"}, []) ==
               {[to: "/posts"], {:info, "Sign in first"}}
    end

    test "raises on anything else" do
      assert_raise ArgumentError, ~r/Invalid redirect_path return value: \{"\/posts", :loud, "x"\}/, fn ->
        Authorizer.redirect_opts({"/posts", :loud, "x"}, [])
      end

      assert_raise ArgumentError, ~r/Invalid redirect_path return value: nil/, fn ->
        Authorizer.redirect_opts(fn -> nil end, [])
      end
    end
  end
end
