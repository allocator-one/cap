# Credo is a development dependency of the application, so the check is
# compiled only where Credo is there to run it.
if Code.ensure_loaded?(Credo.Check) do
  defmodule Cap.Credo.NoCatchAllInfoMapping do
    @moduledoc """
    A Credo check that flags a catch-all `info_mapping` in a LiveView's
    `authorize/0` (`Cap.LiveView`).

    Add it to the checks of the application's `.credo.exs`:

        {Cap.Credo.NoCatchAllInfoMapping, []}

    The module exists only where Credo is loaded.
    """
    use Credo.Check,
      base_priority: :high,
      category: :warning,
      explanations: [
        check: """
        Map every `handle_info` message explicitly in a LiveView's `info_mapping`.

        A catch-all, `defp info_mapping(_), do: :skip` or
        `info_mapping: fn _ -> :skip end`, skips authorization for every message,
        including those of a `handle_info` added later: nothing fails, so nobody
        decides what the new message requires. Without one, the authorization hook
        raises for an unmapped message, which is how it asks.

        A clause whose pattern is a bare variable is flagged unless it
        - forwards that variable to a shared mapper in another module, a
          function named `info_mapping` or `*_info_mapping`
          (`CloudUploadHelpers.info_mapping(msg)`), whose own clauses this check
          scans; or
        - is narrowed by a guard that names its messages (`msg in [...]`,
          `msg == :tick`, a `defguard` like `is_chat_relay/1`). A guard built
          from Kernel's type, size and order tests (`is_tuple/1`,
          `tuple_size/1`, `>`), `not` or `!=` matches whole kinds of message and
          is still flagged; or
        - only raises, refusing every message (a fail-closed default mapper).
        The `info_mapping:` value must be an `fn`, a capture of an `info_mapping`
        or `*_info_mapping` function, or a shared authz builder's
        `Keyword.get(opts, :info_mapping, default)` with such a default. A
        variable or any other expression cannot be checked and is flagged.

        This is a lint, not a proof: a custom guard or a shared mapper can still
        match everything. See `Cap.LiveView`.
        """
      ]

    # Kernel's guard functions and operators: they test a value's type, size or
    # order, so on a bare variable they admit whole kinds of message. Any other
    # local guard call is a `defguard` that names its messages.
    @kernel_guards ~w(is_atom is_binary is_bitstring is_boolean is_exception is_float is_function
                      is_integer is_list is_map is_map_key is_nil is_number is_pid is_port
                      is_reference is_struct is_tuple abs binary_part bit_size byte_size ceil div
                      elem floor hd length map_size max min node rem round self tl trunc tuple_size
                      > < >= <= != !== + - * / not and or andalso orelse == === in =~ <>)a

    @doc false
    @impl true
    def run(%SourceFile{} = source_file, params) do
      issue_meta = IssueMeta.for(source_file, params)

      if test_file?(source_file),
        do: [],
        else: Credo.Code.prewalk(source_file, &traverse(&1, &2, issue_meta))
    end

    defp test_file?(%SourceFile{filename: filename}) do
      String.starts_with?(filename, "test/") or String.contains?(filename, "/test/")
    end

    # `def`/`defp info_mapping(...)` or `*_info_mapping(...)`, guarded or not.
    defp traverse({kind, meta, [head, body]} = ast, issues, issue_meta) when kind in [:def, :defp] do
      case mapping_clause(head) do
        {:ok, arg, guard} -> {ast, maybe_issue(issues, catch_all?(arg, guard, do_body(body)), issue_meta, meta[:line])}
        :error -> {ast, issues}
      end
    end

    # A match's left side is a pattern (`%{info_mapping: m} = authorize()`), not
    # a mapping being defined, so only its right side is inspected.
    defp traverse({:=, meta, [_pattern, value]}, issues, _issue_meta), do: {{:=, meta, [nil, value]}, issues}

    # `info_mapping: <value>` in an authorize map or keyword list.
    defp traverse({:info_mapping, value} = ast, issues, issue_meta) do
      {ast, maybe_issue(issues, catch_all_value?(value), issue_meta, line_of(value))}
    end

    defp traverse(ast, issues, _issue_meta), do: {ast, issues}

    defp mapping_clause({:when, _, [{name, _, [arg]}, guard]}) when is_atom(name),
      do: if(mapper_name?(name), do: {:ok, arg, guard}, else: :error)

    defp mapping_clause({name, _, [arg]}) when is_atom(name),
      do: if(mapper_name?(name), do: {:ok, arg, nil}, else: :error)

    defp mapping_clause(_head), do: :error

    defp mapper_name?(name) do
      string = Atom.to_string(name)
      string == "info_mapping" or String.ends_with?(string, "_info_mapping")
    end

    # An `fn` is checked clause by clause and a mapper capture where the mapper
    # is defined; a shared authz builder's `Keyword.get(opts, :info_mapping,
    # default)` passes the caller's value through (checked where the caller writes
    # it) and its own default is checked here. Anything else (a variable, another
    # call) cannot be read here, so it is refused.
    defp catch_all_value?({:fn, _, clauses}), do: Enum.any?(clauses, &catch_all_fn_clause?/1)
    defp catch_all_value?({:&, _, [capture]}), do: not mapper_capture?(capture)

    defp catch_all_value?({{:., _, [{:__aliases__, _, [:Keyword]}, :get]}, _, [_opts, :info_mapping, default]}),
      do: catch_all_value?(default)

    # A literal atom is a key pairing (`{:info_mapping, :info_context}`), never a
    # mapping function, which the authorization hook calls.
    defp catch_all_value?(value) when is_atom(value), do: false
    defp catch_all_value?(_value), do: true

    defp line_of({_form, meta, _args}) when is_list(meta), do: meta[:line]
    defp line_of(_value), do: nil

    defp do_body(body) when is_list(body), do: Keyword.get(body, :do)
    defp do_body(_body), do: nil

    defp catch_all_fn_clause?({:->, _, [[{:when, _, [arg, guard]}], body]}), do: catch_all?(arg, guard, body)
    defp catch_all_fn_clause?({:->, _, [[arg], body]}), do: catch_all?(arg, nil, body)
    defp catch_all_fn_clause?(_clause), do: false

    # A bare-variable pattern matches every message unless a guard names some, or
    # the body hands the message to another module's mapper. A body that only
    # raises refuses every message, which is the opposite of a catch-all.
    defp catch_all?(_arg, _guard, {:raise, _, _args}), do: false

    defp catch_all?(arg, guard, body) do
      case variable_name(arg) do
        nil -> false
        name when is_nil(guard) -> not remote_forward?(body, name)
        name -> not naming_guard?(guard, name)
      end
    end

    defp variable_name({name, _meta, context}) when is_atom(name) and is_atom(context), do: name

    # `_ = msg` binds without restricting, so it still matches every message;
    # `{:updated, _id} = msg` names its message.
    defp variable_name({:=, _, [left, right]}) do
      case {variable_name(left), variable_name(right)} do
        {nil, _right} -> nil
        {_left, nil} -> nil
        {left_name, right_name} -> if underscored?(left_name), do: right_name, else: left_name
      end
    end

    defp variable_name(_pattern), do: nil

    defp remote_forward?({{:., _, [module, fun]}, _, args}, name) when is_atom(fun) and is_list(args) do
      remote_module?(module) and mapper_name?(fun) and Enum.any?(args, &(variable_name(&1) == name))
    end

    defp remote_forward?(_body, _name), do: false

    defp remote_module?({:__aliases__, _, _}), do: true
    defp remote_module?(module) when is_atom(module), do: true
    defp remote_module?(_module), do: false

    # A guard narrows the clause only when it names messages: the message (or an
    # element of it) equal to a literal, the message in a literal list or module
    # attribute, or a `defguard` called on the message. Either side of `and` may
    # name them; both sides of `or` must. Everything else (Kernel's type, size and
    # order tests, local or as `Kernel.`/`:erlang.` calls, `not`, `!=`) is broad.
    defp naming_guard?({op, _, [left, right]}, var) when op in [:and, :andalso],
      do: naming_guard?(left, var) or naming_guard?(right, var)

    defp naming_guard?({op, _, [left, right]}, var) when op in [:or, :orelse],
      do: naming_guard?(left, var) and naming_guard?(right, var)

    defp naming_guard?({op, _, [left, right]}, var) when op in [:==, :===],
      do: (message?(left, var) and literal?(right)) or (message?(right, var) and literal?(left))

    defp naming_guard?({:in, _, [value, members]}, var), do: message?(value, var) and literal?(members)

    defp naming_guard?({{:., _, [module, fun]}, _, args}, var) when is_list(args),
      do: not kernel_module?(module, fun) and Enum.any?(args, &message?(&1, var))

    defp naming_guard?({name, _, args}, var) when is_atom(name) and is_list(args),
      do: name not in @kernel_guards and Enum.any?(args, &message?(&1, var))

    defp naming_guard?(_broad, _var), do: false

    defp message?(value, var), do: variable_name(value) == var or element_of?(value, var)

    defp element_of?({:elem, _, [tuple, index]}, var) when is_integer(index), do: variable_name(tuple) == var
    defp element_of?(_value, _var), do: false

    defp kernel_module?({:__aliases__, _, [:Kernel]}, fun), do: fun in @kernel_guards
    defp kernel_module?(:erlang, fun), do: fun in @kernel_guards
    defp kernel_module?(_module, _fun), do: false

    # A literal names values without reading the message: atoms, numbers and
    # binaries, module attributes, and lists or tuples built only from them.
    defp literal?(value) when is_atom(value) or is_number(value) or is_binary(value), do: true
    defp literal?({:@, _, _attribute}), do: true
    defp literal?(values) when is_list(values), do: Enum.all?(values, &literal?/1)
    defp literal?({:{}, _, elements}) when is_list(elements), do: Enum.all?(elements, &literal?/1)
    defp literal?({left, right}), do: literal?(left) and literal?(right)
    defp literal?(_value), do: false

    defp underscored?(name), do: name |> Atom.to_string() |> String.starts_with?("_")

    defp mapper_capture?({:/, _, [{name, _, context}, 1]}) when is_atom(name) and is_atom(context), do: mapper_name?(name)

    defp mapper_capture?({:/, _, [{{:., _, [module, fun]}, _, []}, 1]}) when is_atom(fun),
      do: remote_module?(module) and mapper_name?(fun)

    defp mapper_capture?(_capture), do: false

    defp maybe_issue(issues, false, _issue_meta, _line_no), do: issues

    defp maybe_issue(issues, true, issue_meta, line_no) do
      issue =
        format_issue(issue_meta,
          message:
            "Catch-all info_mapping skips authorization for every message, future ones included. " <>
              "Map each handle_info message explicitly. See Cap.LiveView.",
          line_no: line_no,
          trigger: "info_mapping"
        )

      [issue | issues]
    end
  end
end
