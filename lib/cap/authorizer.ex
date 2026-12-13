defmodule Cap.Authorizer do
  @moduledoc """
  Resolves the contexts a door names and checks the principal's capabilities
  in each.

  A door (a controller action, a LiveView action, event or message) declares
  what it requires as a map of context key to capabilities, and how to load
  each context as a map of context key to function. This module loads every
  required context, asks the host which capabilities the principal holds
  there, and answers with the loaded contexts or the reason it stopped.

  The plug and the hooks call it; an application calls it directly where it
  authorizes outside a door, with the same `authorize/0` configuration.
  """

  @type result ::
          {:ok, contexts :: map(), capabilities :: map()}
          | {:error, :unauthorized}
          | {:error, :missing_context, term()}
          | {:error, :missing_required_capabilities}

  @doc """
  Loads each required context and checks the principal holds its capabilities.

  `host` is asked only for `capabilities/2`, so outside a door any module
  that answers it will do.

  `required` maps a context key to the capabilities needed there,
  `context_fns` maps the same keys to the functions that load the contexts,
  and `context_fn_args` are the arguments those functions take.

  Returns `{:ok, contexts, capabilities}` with, per key, the loaded context
  and everything the principal holds in it. Stops at the first context the
  principal lacks a capability in with `{:error, :unauthorized}`. A key
  mapped to an empty list requires nothing of the principal and is loaded and
  returned all the same: a door uses it when the context's loader is itself the
  access rule, such as one that resolves a record only for a caller who may
  reach it and refuses the rest. The host's `c:Cap.Host.capabilities/2` is
  still asked about that context. A key without a loader is `{:error, :missing_context, key}`, and an empty
  `required` is `{:error, :missing_required_capabilities}`: a door that
  requires nothing says so explicitly, never by an empty map.
  """
  @spec fetch_authorized_context(module(), Cap.Host.principal(), map(), map(), list()) :: result()
  def fetch_authorized_context(host, principal, %{} = required, %{} = context_fns, context_fn_args)
      when map_size(required) > 0 do
    results =
      Enum.reduce_while(required, {%{}, %{}}, fn {key, capabilities}, {contexts, held_by_key} ->
        case Map.fetch(context_fns, key) do
          {:ok, context_fn} ->
            context = apply(context_fn, context_fn_args)
            held = host.capabilities(context, principal)

            if Enum.all?(capabilities, &Cap.has_capability?(&1, held)) do
              {:cont, {Map.put(contexts, key, context), Map.put(held_by_key, key, held)}}
            else
              {:halt, {:error, :unauthorized}}
            end

          :error ->
            {:halt, {:error, :missing_context, key}}
        end
      end)

    with {%{} = contexts, %{} = held_by_key} <- results do
      {:ok, contexts, held_by_key}
    end
  end

  def fetch_authorized_context(_host, _principal, %{} = required, %{} = _context_fns, _context_fn_args)
      when map_size(required) == 0, do: {:error, :missing_required_capabilities}

  def fetch_authorized_context(_host, _principal, _required, _context_fns, _context_fn_args), do: {:error, :unauthorized}

  @doc """
  The module's `authorize/0` configuration, or `nil` when it defines none.
  """
  @spec authorize_config(module()) :: map() | nil
  def authorize_config(module) do
    if Code.ensure_loaded?(module) and function_exported?(module, :authorize, 0), do: module.authorize()
  end

  @doc """
  Turns a door's `redirect_path` into redirect options and an optional flash.

  `redirect_path` is a path, or a function of zero or two arguments (called
  with `fn_args`) returning one. Either may give `{path, level, message}`
  instead of a bare path to choose the flash shown with the redirect. A path
  with a host redirects externally.
  """
  @spec redirect_opts(function() | binary() | tuple(), list()) ::
          {[{:to | :external, binary()}], {:error | :warning | :info | :success, binary()} | nil}
  def redirect_opts(redirect_path_or_fn, fn_args) do
    result =
      cond do
        is_function(redirect_path_or_fn, 2) -> apply(redirect_path_or_fn, fn_args)
        is_function(redirect_path_or_fn, 0) -> redirect_path_or_fn.()
        true -> redirect_path_or_fn
      end

    {redirect_to, custom_flash} =
      case result do
        {path, level, message}
        when is_binary(path) and level in [:error, :warning, :info, :success] and is_binary(message) ->
          {path, {level, message}}

        path when is_binary(path) ->
          {path, nil}

        other ->
          raise ArgumentError, """
          Invalid redirect_path return value: #{inspect(other)}.

          Expected one of:
            - a string path
            - {path, level, message} where path is a string, level is one of
              :error, :warning, :info, :success, and message is a string

          For example: {"/entities/1", :info, "Message"}
          """
      end

    redirect_type = if URI.parse(redirect_to).host, do: :external, else: :to

    {[{redirect_type, redirect_to}], custom_flash}
  end
end
