# Changelog

## v0.1.2

- Cap is under the MIT licence.

## v0.1.1

- `Cap.Credo.NoCatchAllInfoMapping` is defined when Cap is a dependency of an
  application that has Credo. Cap declared Credo for `:dev` and `:test` only,
  which an application ignores when it compiles Cap, so Cap could compile
  before Credo and leave the check out.

## v0.1.0

First version of Cap as a project of its own. Until now it was developed
inside the application it was written for; the history of this repository is
the history of those files.

- `Cap.Registry`, `Cap.Capability` and the `~CAP` sigil.
- `Cap.Host`, the behaviour an application implements to name its principal,
  its capabilities and its denials.
- `Cap.Controller`, `Cap.LiveView` and `Cap.LiveComponent`, with compile-time
  validation of `authorize/0`.
- `Cap.Testing` for an application's coverage test, and the
  `Cap.Credo.NoCatchAllInfoMapping` check.
