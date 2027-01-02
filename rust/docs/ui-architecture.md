# Recovered UI architecture

The Rust UI follows one direction:

```text
retail resource evidence -> generated Bevy scene -> bind once
                                                 -> typed interaction
                                                 -> game resources / screen state
                                                 -> presentation rendering
```

Recovered hierarchy, layout, tags and initial widget structure are generated
from committed evidence. Handwritten Rust provides semantic interpretation,
event handlers and state projection. Neither side duplicates the other's
screen tree.

## Code organization

- `decomp/tools/ui_resources.py` reads the shared view and text evidence.
  The C++ and Rust generators each apply their own platform rules. The
  Rust generator emits scene fragments for controls and static presentation.
  It indexes the nodes in evidence order before linking parents. This preserves
  sibling order even when a child appears first. Duplicate IDs, missing parents
  and disconnected cycles fail generation. Group Windows patches by view
  once when loading evidence. Keep their order within each view and parse
  additional child nodes with the same parser as the base Windows nodes.
- `ui/generated` has one scene function per recovered view, and a component
  on its root with an `Entity` field for each control.
- `ui/retail` owns image handles, palette and font resolution, scene
  primitives and `SceneParts`.
- `ui/widgets` owns reusable controls and their input and visual behavior.
  Screens bind controls to typed operations. For example, the paired arrows
  supply direction and repeat timing, while each screen chooses the amount
  and the operation to perform.

## Identity and ownership

- The generated scene component is the only way to reach a recovered control.
  Its fields are named after the retail tags, so `scene.okay` replaces a tag
  lookup and a missing or renamed control fails compilation. Tags do not
  exist at runtime.
- A tag is unique within its scope. Containers that repeat tags, such as
  `clu0` to `clu9` or the unit toolbars, become row structs that nest in the
  scene component. `scene.uciv.done` is the civilian toolbar's button and
  `scene.done` ends the turn. A row drops its own number from the tags of
  its children. Two siblings with the same tag get no field.
- Typed game IDs identify domain concepts; Bevy `Entity` identifies a live
  presentation object. Repeated controls with a domain meaning are listed
  once, in one function from the scene to `(domain ID, controls)` pairs.
- Fixed screens bind on `Single<(Entity, &generated::Scene), Added<..>>` and
  read the same component when rendering. Dialogs that may be open more than
  once use `SceneParts<generated::Scene>` with the root they were given.
- A screen's own view component holds only state the scene cannot supply,
  such as a selection or the entities it spawned. Do not copy generated
  handles into it or add a marker for a root that already has a scene type.
- For a snapshot screen, populate once and retain no unnecessary live view.
  Dynamic world objects and interactive collections may use ordinary ECS
  components where their independent lifetime requires it.

## State and rendering

The game in progress is a set of simulation resources, such as `NationEntities`, `MapMgr` and
`TurnState`, and of entities with simulation components, such as ships, military units and
provinces. Do not mirror gameplay into UI components. Camera, selection, window
positions and other presentation state have a distinct screen-local
resource/component owner. Hover, press, focus and slider state belong to the widget.

Systems and handlers take the resources and component queries they use, and no
others. A view redraws when what it shows changes: name the resources in
`game_or_view_changed`, and give Bevy's own `Changed` filters and removal
conditions for the components.

An input handler triggers the command event for an order, such as `RenameUnit`, and
does not write the game itself. Commands that the simulation still offers as functions take
the resources they write as `ResMut`. Taking one mutably counts as a change, so only a
handler that may write should do it, and a system that builds or binds a view never
does. If entry to a screen must first change the game, do it in a separate system
ordered before them, as Trade, Diplomacy and the battle reports do.

An order that can reach any part of the game takes `&mut World`. Queue it from
the handler and show the outcome in a system that runs right after it. For the
map, `order_from_map` does both.

`TurnResponse` gives a `TurnAnswer` to the current prompt and goes where the
turn stops next. A screen with its own pending work uses `TurnNavigation`
directly.

Do not bypass change detection or call `set_changed` in a screen. The civilian
work animation draws from the random streams that it shares with the simulation.
They are a resource of their own, which no view shows.

Give state the lifetime of its owner:

- The process owns preferences, the catalog, retail assets, audio, and the few
  values retail itself never resets. Say so on the type, as `LastCityAdvice`
  and `AlternateInteriorMinister` do.
- A game owns the simulation resources, `StrategicView`, `CityWindows` and `Briefings`.
  `install_session` replaces all of them. Entering the main menu ends them,
  after the last screen has closed.
- A screen owns its entities, with their view components, and any resource it
  removes on exit.

`Local` lasts for the process, so keep only caches, scratch buffers and
animation phases there. Nothing in it may decide what a later game shows.

Request `World` only where Bevy requires it, such as `FromWorld`. Work that
needs other resources after an observer or a dialog runs as an ordinary system
through `run_system_cached_with`. New, loaded and scenario games are all
installed by `install_session` this way.

Declare when a view redraws where its system is registered. Use
`game_or_view_changed::<F>`, where `F` matches the views and inputs that can
change without the game, instead of an early return in the system. Bevy
evaluates run conditions even when another one skips the system. A system also
gated by an open modal must therefore check its own inputs, or it would miss
what changed behind the modal.

Views do not track which part of the game they show. Repeat the projection
after any change, and write only what differs: use `set_if_neq` for components
and `ShownPicture` for a painted map, where the texture upload is the cost and
not the painting.

Open a dialog with `open_dialog` or `open_linger_dialog`. They spawn the modal
and run its binder, so a dialog cannot appear with unbound controls.

Screens read the game to render, including after orders issued
outside a button handler. On entering Trade, the simulation refreshes capacity before
recalling orders. Its borrowed `TradeBoard` shares one bid count across
the rows of a render. Each edit checks the live ledger again, so a sale
quantity event cannot replace a newer bid.

Read the editor or checked controls when a form is accepted. A save editor
owns its slot. A load confirmation keeps the slot selected when it opened.

In random setup, `GamePreferences` holds the accepted difficulty, name
mode and resolved country name. `RandomPlanet` retains the generated world,
its selectable map and the random streams needed to roll the next planet.
The seed editor reads the generated world's scenario tag. Returning from
capital placement restores the controls from preferences and reuses the
planet, including the selected nation.

Battle reports store historical names and summaries on each
`BattleReportSide`. Loading restores those strings, including empty ones.
The report screen supplies localized captions for pending sides on first
open. Clearing the reports also drops their captions.

Bind interactions to direct typed operations. Constants used by one handler
belong in its closure. The resulting coarse screen renderer reads the
authoritative state and writes Bevy `Text`, `Node`, `Visibility`,
`ImageNode` or `BackgroundColor` directly. Standard change detection is
sufficient until profiling demonstrates a need for smaller update units.

Use stock Bevy headless widgets for input behavior where possible; recover
a specific retail skin or interaction only when necessary. `RetailSidewaysArrow`
needs hold-repeat, and `RetailPageCorner` needs its triangular hit test;
these are behavior, not reasons to introduce a general widget framework.
Passive visual children should not acquire mirror components and their own
projection systems.

For a fixed list or a two-sided report, attach the rows to their panels
in display order and call `bind_paged_rows` after spawning them. It reads
`Children` once the rows exist, derives the last page from the longer side,
and changes visibility only on outgoing and incoming rows. A panel must
contain only rows. In the deal book, `DealBookView` selects the section
and `PageIndex` selects a spread. Bind report history once. A change of
commodity builds the category pages, while page turns change visibility
within the existing section.

Bind strategic map roster buttons with `bind_roster_action`. A page turn
can hide the row before Bevy propagates visibility to its children. The
binding checks the modal, row and button both on activation and when
the queued action runs.

Locally shown children use `Visibility::Inherited` so hiding a container
also hides its controls. A picture button whose idle artwork is blank keeps
its hit target visible and changes only the image alpha on press. Test this
with pointer events through Bevy layout and picking, including release and
disabled behavior. When replacing a two-picture button's artwork, insert
`RetailPictureSwap` and let its observer choose the frame from the button's
current pressed and checked state.

Keyboard shortcuts and held arrows can bypass Bevy picking. Use
`EnabledControls` to check local visibility, inherited visibility and
`InteractionDisabled`. Screen actions also use `screen_control_accepts_input`
to respect open modals, pending transitions and notices queued for the
current screen. Use `bind_window_action` for menu buttons and window controls.
It checks eligibility at activation and again in command order so a notice,
page turn or pending transition can block a queued action.

The active view owns `RequestedCursor`. The primary window displays the
arrow while a modal covers the view, then resumes the underlying request.
Despawning the view releases its cursor even when the pointer never moves.

In tactical battles, follow a change of selection or position when the
the simulation applies an action. This preserves manual pans across unrelated
updates. Resolve a click using the displayed surface offset because a
previous order may have requested a pan in the same frame. A rejected
deployment can skip redraw. A live attack or move can refresh reachability
even when the target is rejected.

The land battlefield requires a separate playback timeline. Observers
commit the queue immediately so a second activation in the same flush
cannot overwrite it. Consuming effects leaves the camera change tick
alone. Piece projection reuses scratch storage, draining all entity
bindings after each pass. The live pieces define which units, guides
and terrain cells survive the next projection.

## City buildings

The city canvas keeps the recovered draw order, hit masks and sprite
entities together. Hover reads the current cursor. A click uses the
position from Bevy's hit event and tests the same masks in reverse draw
order. A hidden building can still be a construction site. Resolve the
clicked slot against the live windows and foreground modal when applying
the request, so one facility opens at most one production window.

Use the retail picture cache for static sprites. A building's color key
comes from the bottom-left palette index. Animation strips depend on
neighboring buildings, so apply their overlaps to the indexed pixels
before creating the screen's image. Strips share the canvas start time.
A hidden strip resumes at the current frame when revealed.

## Strategic map orders

`StrategicView` is the game's camera. It survives visits to other screens
and supplies the origin for saves. `MapSelection` lives on the strategic
map root. Each new root starts a new order cycle. City placement uses
the camera without a selection. Use `MapInteraction` for orders that can
change both. Toolbars observe changes to the selection and game, while
the minimap observes the camera, game and local drag.

Route toolbar actions through `bind_screen_action` and check the active
selection before applying an order. Two activations may arrive before the
visible command page catches up. Pass the current selection to the simulation for
subsequent cycles and tile actions.
The simulation chooses the next unit and consumes its completion once. Bevy centers
the camera, plays cues and displays the returned message. A normal press
resolves the live tile again using the same priority rules as hover.

Naval focus identifies a force or an empty zone. Read a selected force’s
location from the live roster. A roster row keeps the ship ID so activation
can resolve current membership. Switching tools releases a temporary fleet.
A committed fleet stays in the queue and its roster entry points to the order
marker. On map entry the player’s uncommitted ships become available for
assembly again, including after loading a save that has no selection cursor.

Civilian workers of one profession share their animation images. Each keeps
its own step, but one clock advances them all. Every tick visits them in draw
order, so the same workers consume the same random draws at any frame rate.

## Turn prompts and modal input

Core runs the whole turn. `begin_campaign` starts it and `answer` accepts a typed `TurnAnswer`, checks it against the pending
decision and runs to the next `TurnStop`. A battle that finishes does the same.
Each of them takes the `TurnOptions` that retail reads from the preferences. A
client without a screen needs nothing else, so do not add a step between two
stops to the app. `TurnResponse::answer` gives the answer and routes the
resulting stop together. `close_report` returns optional reports to the
current map phase without advancing the simulation.

Core performs any work that belongs to presenting a prompt, including random
draws, before it reports the stop. For example, `current_town_naming` already
holds the suggested name and a new edition its minister messages, so binding
the prompt twice cannot draw twice. Core also fights the battles the player does
not watch. Presenting a stop never changes the game.

Newspaper selection happens once in `construct_newspaper_pages`.
A page records the chosen row for each story. Read both text blocks from
that row when binding the view, including when reopening a back issue.
Several rows can have the same story ID and different text or usage history.

`PendingTurnMessages` belongs to the destination screen. Its queue blocks
screen actions between dialogs, even before the next modal is spawned.
A queued land sale for the map leaves the newspaper controls available.
The newspaper owns the reward list until it closes. Its queue tracks the
unread range. Each notice or reward is consumed once when the spawned
dialog's controls are bound.

Bevy keeps controls alive until the state transition runs. For repeated
prompts on a retained screen, `TurnNavigation` uses
`NextState::set_if_different`. This immediately blocks a second response.
Present the first item in `OnEnter` and the next item in `next_prompt(screen)`
(the same-screen `OnTransition` schedule). A screen that needs a fresh tree
on each visit, such as town naming, uses a full transition.

`open_dialog` returns the modal barrier. It owns the generated
scene through `ChildOf` and leaves with the screen through `DespawnOnExit`.
Bind shortcuts and dismissal to the barrier. The binder receives the root
and the opening data once, after the scene hierarchy exists. Keep components
for data that the open view still needs, such as a selected page. Text-only
notices can use `spawn_text_notice` directly.

Use `bind_screen_action` to open a menu or act on a screen control. Use
`bind_window_action` for a window control that can leave its owner open,
such as a page turn or a menu item that opens a nested prompt. Both use
`bind_control_action` to check the button and its input scope at activation
and again when the action runs in command order. This rejects a press on
a hidden button even if it becomes visible before the queue drains. It
also rejects stale input after an earlier action opens a dialog or starts
a screen transition.

Everything that changes the game or the screen runs in command order,
whichever control or pointer event it comes from. An immediate observer
would let a later press overtake the exit or dialog that an earlier press
requested. The queued event holds the physical input only: `ScreenAction` has
the control and whether Ctrl was held, and an event of its own adds a position
or a country through `bind_queued_action`, as `AmountBarClick` does. Decide
what the input means when it runs, because an earlier tab or radio press can
change it. Never read the keyboard there. Use `bind_radio_action` for radio
buttons. A key activates the button it stands for, or triggers an event with
the same checks at both ends, as `GameShortcut` and `MapShortcut` do. Only
feedback local to a widget or view may apply at once.

For additional restrictions such as battle playback or a paged parent
row, supply the scope to `bind_control_action` so both checks include it.
Use `bind_report_navigation` for reports with a help button and keyboard
exit. Each caller supplies the report's close operation.

For a button that closes its dialog, use `bind_dialog_choice` and handle
the response on `DialogChoice`. The first enabled foreground choice sends
that event and removes the dialog. This keeps confirmation and dismissal
together even when multiple buttons activate in one frame.

## Generated hierarchy

Generated BSN owns `Node`/`Children` hierarchy, retail placement and
static assets. Reusable scene fragments and Parts may contribute children,
but codegen must merge those children with recovered ones into one hierarchy.
`ChildOf` is the runtime hierarchy and lifetime owner.

The scene component and the hierarchy come from the same nodes, so a field
always resolves to a control that was spawned with the scene. Variants of a
view with the same controls share one component type. Row structs are shared
by every scene family in `generated/mod.rs`. Containers in `ROW_CLASSES`
stay rows even where a scene has only one, which lets screens share bindings.

Use `@absolute_bounds` to patch pixel bounds inside a scene while retaining
the widget's clipping, padding and alignment. Use `absolute_node` when
spawning a complete `Node` directly. A centered caption uses its resolved
line height to adjust only the top inset.

Do not invent a selector registry, dynamic binder, generalized `Binding<T>`
graph, lens layer or second tree representation.

Bind once, then use direct `Entity` handles or widget interaction state.
Create a custom relationship or independently queried leaf component only
for a concrete caller that needs it. Do not mimic the C++ class hierarchy
as Rust component classes.

## Validation

Regenerate and check the existing C++/Rust UI code generators, then test
the changed view or interaction against recovered retail behavior. The
production caller must use the recovered scene, not a separate test-only
screen. Verify layout, input timing, event propagation, domain mutations
and the rendered result as appropriate.

The city integration test restores every production dialog with the
English retail assets, checks the university captions, and verifies that
an order change updates the quantity while idle frames leave text alone.
Run it from `rust/` with the installation directory set.

```sh
IMPERIALISM_RETAIL_DIR=/path/to/Imperialism cargo test -p imperialism-app --lib generated_city_dialogs -- --ignored
```
