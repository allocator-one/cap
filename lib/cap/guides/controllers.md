# Controllers

```elixir
use Phoenix.Controller, formats: [:html]
use Cap.Controller, host: MyAppWeb.Authorization, router: MyAppWeb.Router
```

`use Cap.Controller` adds `Cap.Controller.Plug` to the controller's pipeline
at that point, so place it after any plug that must run before authorization
(one that assigns the current user, say).

```elixir
@impl Cap.Controller
def authorize do
  %{
    context: %{
      default: fn _action, conn, _params -> conn.assigns.current_org end,
      item: fn _action, _conn, params -> Items.get_item!(params["id"]) end
    },
    redirect_path: "/items",
    action_mappings: %{
      index: %{default: ~CAP(read)},
      show: %{item: ~CAP(read)},
      update: %{default: ~CAP(read), item: ~CAP(write)},
      health: :skip
    }
  }
end
```

- A context function receives `(action, conn, params)`.
- An action requires every capability of every context key it lists.
- An allowed request continues with the loaded contexts in
  `conn.assigns.authz` (or under `assigns_key`).
- A denied request is handed to the host's `deny/3` and always halted. With
  the default host that is a redirect to `redirect_path` with a flash, or a
  404 when the controller names none, so a denial does not confirm that a
  record exists. `denial_response: :json` answers with a JSON 404.

## What fails, and when

| Mistake | Caught |
| --- | --- |
| A routed action without a mapping | at compile time, with `router:`; otherwise on the first request, which raises instead of running the action |
| A mapping that names a context key without a function | at compile time |
| A capability written without `~CAP` | at compile time |
| An unknown capability name | at compile time, by the sigil |

The controller depends on the router at runtime only, so a router change does
not recompile every controller. The routed-action check therefore runs when
the controller itself compiles: a full build always catches a missing
mapping, and until then the plug raises on that action.

See `Cap.Controller` for every option, including `authorized_action`, a
callback that runs once an action passed its check.
