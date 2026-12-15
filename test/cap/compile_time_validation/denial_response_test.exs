defmodule Cap.CompileTimeValidation.DenialResponseTest.DefaultHost do
  @moduledoc false
  use Cap.Host

  @impl Cap.Host
  def principal(_conn_or_socket), do: nil

  @impl Cap.Host
  def capabilities(_context, _principal), do: []
end

defmodule Cap.CompileTimeValidation.DenialResponseTest.EnvelopeHost do
  @moduledoc false
  use Cap.Host

  @impl Cap.Host
  def principal(_conn_or_socket), do: nil

  @impl Cap.Host
  def capabilities(_context, _principal), do: []

  @impl Cap.Host
  def denial_responses, do: [:json, {:json, :envelope}]
end

defmodule Cap.CompileTimeValidation.DenialResponseTest.BareHost do
  @moduledoc false
  @behaviour Cap.Host

  @impl Cap.Host
  def principal(_conn_or_socket), do: nil

  @impl Cap.Host
  def capabilities(_context, _principal), do: []

  @impl Cap.Host
  def deny(_kind, conn_or_socket, _details), do: conn_or_socket
end

defmodule Cap.CompileTimeValidation.DenialResponseTest do
  # A `denial_response` the host does not answer falls to the answer of a door
  # that set none, so a mistyped one must not compile.
  use ExUnit.Case, async: true

  alias Cap.CompileTimeValidation
  alias Cap.CompileTimeValidation.DenialResponseTest.BareHost
  alias Cap.CompileTimeValidation.DenialResponseTest.DefaultHost
  alias Cap.CompileTimeValidation.DenialResponseTest.EnvelopeHost

  defmodule JsonController do
    @moduledoc false
    def authorize, do: %{context: %{}, action_mappings: %{}, denial_response: :json}
  end

  defmodule MistypedController do
    @moduledoc false
    def authorize, do: %{context: %{}, action_mappings: %{}, denial_response: :jsno}
  end

  defmodule EnvelopeController do
    @moduledoc false
    def authorize, do: %{context: %{}, action_mappings: %{}, denial_response: {:json, :envelope}}
  end

  defmodule NoneController do
    @moduledoc false
    def authorize, do: %{context: %{}, action_mappings: %{}, denial_response: nil}
  end

  test "a value the host does not list fails, and the error says what the host answers" do
    error =
      assert_raise ArgumentError, fn ->
        CompileTimeValidation.validate_controller(MistypedController, nil, EnvelopeHost)
      end

    assert error.message =~ "Unknown denial_response :jsno in authorize/0 of #{inspect(MistypedController)}"
    assert error.message =~ "#{inspect(EnvelopeHost)} answers: :json, {:json, :envelope}"
  end

  test "a host lists the values of its own, and another host does not accept them" do
    assert :ok = CompileTimeValidation.validate_controller(EnvelopeController, nil, EnvelopeHost)

    assert_raise ArgumentError, ~r/Unknown denial_response {:json, :envelope}/, fn ->
      CompileTimeValidation.validate_controller(EnvelopeController, nil, DefaultHost)
    end
  end

  test ":json is accepted by the default host and by a host that declares nothing" do
    assert :ok = CompileTimeValidation.validate_controller(JsonController, nil, DefaultHost)
    assert :ok = CompileTimeValidation.validate_controller(JsonController, nil, BareHost)

    assert_raise ArgumentError, ~r/Unknown denial_response :jsno/, fn ->
      CompileTimeValidation.validate_controller(MistypedController, nil, BareHost)
    end
  end

  test "nil reads as no denial_response" do
    assert :ok = CompileTimeValidation.validate_controller(NoneController, nil, DefaultHost)
  end

  test "use Cap.Controller checks the door against its own host" do
    assert_raise ArgumentError, ~r/Unknown denial_response :jsno/, fn ->
      defmodule UsedController do
        @moduledoc false
        use Phoenix.Controller, formats: [:html]
        use Cap.Controller, host: DefaultHost, router: false

        @impl Cap.Controller
        def authorize, do: %{context: %{}, action_mappings: %{}, denial_response: :jsno}
      end
    end
  end
end
