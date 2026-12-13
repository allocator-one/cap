defmodule Cap.Credo.NoCatchAllInfoMappingTest do
  @moduledoc """
  Tests the Credo check that flags a catch-all `info_mapping`, which would
  silently skip authorization for every `handle_info` a LiveView gains later.
  """

  use ExUnit.Case, async: true

  alias Cap.Credo.NoCatchAllInfoMapping
  alias Credo.SourceFile

  # `Credo.SourceFile.parse/2` calls into Credo's own workers. Credo is not a
  # runtime dependency, so its supervision tree is started here, unless a
  # Credo run in this BEAM already started it outside the application
  # controller.
  setup_all do
    case Application.ensure_all_started(:credo) do
      {:ok, _apps} -> :ok
      {:error, {:credo, {{:already_started, _pid}, _mfa}}} -> :ok
    end
  end

  defp run(source, filename \\ "lib/my_app_web/live/some_live.ex") do
    source
    |> SourceFile.parse(filename)
    |> NoCatchAllInfoMapping.run([])
  end

  defp flagged_lines(source), do: source |> run() |> Enum.map(& &1.line_no) |> Enum.sort()

  test "flags a bare-variable clause that does not hand the message to another module" do
    source = """
    defmodule SomeLive do
      defp info_mapping({:updated, _id}), do: :skip
      defp info_mapping(_), do: :skip
      def info_mapping(message) do
        Logger.debug(inspect(message))
        :skip
      end
      defp info_mapping(msg), do: skip_all(msg)
      def authorization_info_mapping(_message), do: :skip
      defp info_mapping(msg), do: Map.get(%{}, msg, :skip)
      defp info_mapping(msg), do: Helpers.skip(msg)
      defp info_mapping(_ = _message), do: :skip
      defp info_mapping(message = _), do: :skip
    end
    """

    assert flagged_lines(source) == [3, 4, 8, 9, 10, 11, 12, 13]
  end

  test "flags a guard that admits whole kinds of message" do
    source = """
    defmodule SomeLive do
      defp info_mapping(msg) when is_atom(msg), do: :skip
      defp info_mapping(msg) when is_tuple(msg) or msg == :tick, do: :skip
      defp info_mapping(msg) when not is_nil(msg), do: :skip
      defp info_mapping(msg) when msg != :tick, do: :skip
      defp info_mapping(msg) when is_tuple(msg) and tuple_size(msg) > 0, do: :skip
      defp info_mapping(msg) when msg > 0, do: :skip
      defp info_mapping(msg) when is_atom(msg) or msg == :tick, do: :skip
      defp info_mapping(msg) when tuple_size(msg) == 2, do: :skip
      defp info_mapping(msg) when map_size(msg) == 0, do: :skip
      defp info_mapping(msg) when is_tuple(msg) == true, do: :skip
      defp info_mapping(msg) when is_atom(msg) === true, do: :skip
      defp info_mapping(msg) when :a in [:a], do: :skip
      defp info_mapping(msg) when Kernel.is_atom(msg), do: :skip
      defp info_mapping(msg) when :erlang.is_tuple(msg), do: :skip
      defp info_mapping(msg) when msg in [msg], do: :skip
    end
    """

    assert flagged_lines(source) == Enum.to_list(2..16)
  end

  test "flags an anonymous mapping or a capture that matches every message" do
    source = """
    defmodule SomeLive do
      def a, do: %{info_mapping: fn _message -> :skip end}
      def b, do: %{info_mapping: fn msg when is_tuple(msg) -> :skip end}
      def c, do: %{info_mapping: &skip/1}
      def d, do: %{info_mapping: &Helpers.skip/1}
      def e(mapping), do: %{info_mapping: mapping}
      def f, do: %{info_mapping: build_mapping()}
      def g(opts), do: %{info_mapping: Keyword.get(opts, :info_mapping, fn _ -> :skip end)}
      def h, do: %{info_mapping: fn _ = _m -> :skip end}
    end
    """

    assert flagged_lines(source) == [2, 3, 4, 5, 6, 7, 8, 9]
  end

  test "accepts explicit, naming-guarded, forwarded and fail-closed clauses, and mapper captures" do
    source = """
    defmodule SomeLive do
      def a, do: %{info_mapping: &info_mapping/1}
      def b, do: %{info_mapping: &CloudUploadHelpers.info_mapping/1}
      def c, do: %{info_mapping: &SignDocumentHost.authorization_info_mapping/1}
      def d, do: %{info_mapping: fn :tick -> :skip end}
      def e(opts), do: %{info_mapping: Keyword.get(opts, :info_mapping, &default_info_mapping/1)}
      def f, do: %{info_mapping: mapping} = authorize()
      def g, do: [{:event_mappings, :event_context}, {:info_mapping, :info_context}]

      defp info_mapping(:tick), do: :skip
      defp info_mapping({:updated, _id}), do: %{org: :view}
      defp info_mapping(message) when message in [:start, :stop], do: :skip
      defp info_mapping(message) when is_chat_relay(message), do: :skip
      defp info_mapping(message) when message in @cloud_upload_messages, do: :skip
      defp info_mapping(message) when is_tuple(message) and message == {:tick, 1}, do: :skip
      defp info_mapping(message) when is_tuple(message) and elem(message, 0) == :tick, do: :skip
      defp info_mapping(message) when ChatRelay.is_chat_relay(message), do: :skip
      defp info_mapping({:updated, _id} = _message), do: :skip
      defp info_mapping(:tick = _message), do: :skip
      def e2, do: %{info_mapping: fn {:updated, _id} = _m -> :skip end}
      defp info_mapping(message), do: CloudUploadHelpers.info_mapping(message)
      defp default_info_mapping(message), do: raise(ArgumentError, "unexpected: \#{inspect(message)}")
    end
    """

    assert run(source) == []
  end
end
