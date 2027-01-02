# Migrating the simulation to Bevy ECS

The first eight stages moved gameplay state from `GameState` into a Bevy `World`
and put the turn phases on a schedule. The [gameplay processes](#gameplay-processes)
below explain how systems share the work within each phase and where retail
order affects the outcome.

Retail behavior does not change. Save files, iteration order, random draws and every
result that the C++ parity tests compare stay the same after each stage.

## Target

| State | Representation |
| --- | --- |
| Military units, civilians, ships, admirals, task forces, missions | entities |
| Nations, provinces, towns | entities |
| Capital production, orders, stock, workforce and transport | components on the great power |
| Turn, random streams, catalog, market, diplomacy, technology, news, pending turn decision | resources |
| Terrain tiles, sea zones and other dense grids | arrays inside a resource |

- A tactical battle stays one value inside the pending decision. It works on copies of
  the units that fight, reads nothing else, and writes the result back to their entities
  when it ends. Spawning the copies would put two entities in the world for one unit.
- Components hold facts about one entity. States that exclude each other, such as a
  unit's order, stay one enum. Relationships between entities use Bevy relationships
  where both directions are needed.
- Systems declare the queries they need. Calculations work on component values,
  borrowed rows or iterators over the relevant population.
- Entities refer to each other by `Entity`. The nation and province tables map
  retail slots to entities. Rosters preserve order where it affects gameplay.
- A player command is an event. `SimulationPlugin` observes it, validates it and applies
  it in one system. The UI submits the intent and does not know which state a rule writes.
- Screens redraw when the components and resources they show change, using Bevy's own
  filters and conditions.
- The simulation runs without the app. Headless tests, the parity tests and the app run
  the same systems and schedules.

## Rules for every stage

- A stage removes the previous owner of the state it moves. There are no synchronized
  copies, shadow entities or adapters between two models.
- Query order is never gameplay order. Anything ordered in retail has an explicit order:
  a roster of entities, a dense array or a sort key.
- `Entity` values never leave the world. The stable game identifiers appear only in
  saves, captures and tests. Loading spawns everything first and resolves references second.
- A rule validates before it writes. Work that has to happen together is one function
  or one exclusive system, not a chain of observers.
- Tests start a world and run the real systems in it. Nothing copies the game to run a rule.
- The simulation runs single threaded, in a declared order.
- A stage is done when the workspace checks, the C++ parity suite, the retail asset
  tests and the recorded campaigns all agree with the stage before it.

## Storage stages

1. **One world.** `GameState` becomes a resource of the app's world. `GameSession`,
   `GameActions`, `PlayerActions` and `Change` go away, so rules have ordinary results
   again and Bevy tracks mutation.
2. **Resources and explicit dependencies.** `GameState` is split into one resource per
   subsystem, and its methods become functions that name the state they read and write.
   A record form remains for decoding saves and comparing results.
3. **Navy.** Ships, admirals and task forces become entities, with fleet membership and
   admiral postings as relationships.
4. **Army.** Military units, missions and provinces become entities.
5. **Civilians.** Civilian units and their assignments become entities.
6. **Nations.** Nations, cities and towns become entities with separate components for
   treasury, production, workforce and stockpile. Player commands on the management
   screens become events, and every screen names the components and resources it shows.
7. **Turn schedule.** Turn processing becomes the `AdvanceTurn` schedule, with one system
   for each phase. The saved phase says which one is due, and a pending decision suspends
   the schedule.
8. **Crates.** The model and the simulation become separate crates. `imperialism-formats`
   needs only the model, and a headless run needs only the simulation.

## Gameplay processes

For each change, trace the retail reads, writes, random draws and decision stops.
Put independent work on the schedule. Keep dependent work together in explicit
retail order. Follow the change through the player command, display and saved
state where they are affected.

### Military maintenance

[`TSimMgr::DoMilitary`](../../decomp/src/game/ui_screens/TSimMgr.cpp) grows
militia, then pays and issues orders for each eligible great power in ascending
slot order. [`TGreatPower::PayForMilitary`](../../decomp/src/game/nation/TGreatPower.cpp)
uses the kinds of the units and ships the power owns. Strength, station and fleet
membership do not affect the charge.

The [military systems](../crates/imperialism-simulation/src/military_phase.rs)
count garrisons once on recruitment turns. Spawns follow nation slots and each
nation's holdings so IDs and seniority are stable. After those spawns, maintenance
sums arms once per army unit and ship into a temporary fixed-size table. Each
eligible power records and pays its own bill, including a zero bill. Orders cannot
change a later power's bill or observe its balance, so the deductions can run
together. Advisory selection and orders stay paired per AI power because they
share diplomacy, mission state and random draws. Army reports must be cleared
before the navy writes its reports.

### Civilian work

[`TSimMgr::AdvanceGlobalTurnStateMachine`](../../decomp/src/game/ui_screens/TSimMgr.cpp)
posts military as the next phase before calling `DoCivilians`. Town naming
can suspend the turn after all powers finish. Resuming must never tick an
order twice.

1. [`TCivMgr::ResolveCivilianDisputes`](../../decomp/src/game/city_ui/TCivMgr.cpp)
   runs before the optional-phase eligibility check. Compare developers in
   ascending tile order and front-to-back stack order. Only a tie with the
   current winner consumes a CRT draw. Refund losers in that same stack order.
2. Visit present major powers except protectorates in ascending slot order.
   [`TGreatPower::ContinueCivilianOrders`](../../decomp/src/game/nation/TGreatPower.cpp)
   visits the tracked roster in cycle order. Stack depth and cycle position
   are independent. [`TCivUnit::ContinueOrders`](../../decomp/src/game/military/TCivUnit.cpp)
   leaves sleepers alone and completes timed work when the decremented
   signed count is below one. Each depot or port completion retraces supply
   routes immediately. A rail laid later cannot affect that trace.
3. [`TCityInteriorMinister::ProcessUnitOrders`](../../decomp/src/game/city_ui/TCityInteriorMinister.cpp)
   plans after its own completions, even with no workers. Builders precede
   local development, then prospecting and purchases. The planner checks
   other powers' development orders, eight-turn purchase orders and completed
   land claims. Later slots must still have their original countdowns.
   New assignments first advance next turn.
4. Humans swap each strictly higher-priority candidate into place immediately.
   This can reverse equal priorities. The sort can run after all slots because
   other powers inspect the tile stacks and orders, never a human's cycle.
   Each nation keeps its own positions in the shared cycle.

The [civilian systems](../crates/imperialism-simulation/src/civilian_work.rs)
collect one roster per power in one pass after disputes. Only active workers
enter the mutable work query. Development, prospecting, forts and purchases
do not affect supply tracing. Rail and town completions enter the command
queue in cycle order. Each [engineer depot or port](../../decomp/src/game/city_ui/TCivMgr.cpp#L865)
traces supply after construction, including the new sea connection for a port.
A rail completed later in the cycle cannot affect that trace. The schedule
flushes the batch before [AI planning](../crates/imperialism-simulation/src/ai_civilian.rs).
Each minister indexes occupied work sites from the live orders and reserves
new development immediately. Only membership matters for these indexes.
Tile and roster order still determine every choice and draw.

### City economy

A great power [creates and owns its city](../../decomp/src/game/nation/TGreatPower_lifecycle.cpp).
[Becoming a protectorate](../../decomp/src/game/nation/TGreatPower.cpp) frees the
city while the country survives. The save format already represents that case
with an inactive city and omits it on export. Each major therefore carries
the capital components directly, and protectorates skip the phase. Towns can
change hands with territory and retain their own entities and relationships.
The player dialogs, command observers, task queue and minister use the same
[order limits and reservations](../crates/imperialism-simulation/src/city/production/api.rs)
on a single borrowed economy.

[`TSimMgr::DoCityAndTransport`](../../decomp/src/game/ui_screens/TSimMgr.cpp)
finishes each eligible local power in descending slot order after posting the
pressure phase. The [city schedule](../crates/imperialism-simulation/src/city_transport_phase.rs)
runs once per occupied slot. This keeps unit IDs, name draws and minister
decisions interleaved and reuses the same systems and transport buffers.

1. The [interior minister](../../decomp/src/game/city_ui/TCityInteriorMinister.cpp)
   supplies the previous orders, ends production, then replaces those orders.
   Planning reserves resources immediately and shares the CRT random stream.
2. [`TTaskList::ProcessTasks`](../../decomp/src/game/tactical_ui/TTaskList.cpp)
   reads the growing queue length. Visit appended work after pending siblings
   and compact survivors in place. The retail call site for this method is
   unconfirmed. Keep the port's saved-task and transport-request replay
   between minister orders and the potential summary.
3. [`TCity::ProduceUnits`](../../decomp/src/game/city/TCity.cpp) announces ships
   before recruitment and launches them afterwards. Count armies and fleets
   once up front. Each minister upgrade changes its own army total. Check
   growth after each recruit and each completed ship order so the first
   threshold reached wins. Apply army, navy, developer and merchant rewards
   in that order, then name unnumbered regiments in seniority order.
4. Count supply before advancing region development. The
   [AI override](../../decomp/src/game/nation/TAutoGreatPower.cpp) stops here.
   [Human powers](../../decomp/src/game/nation/TGreatPower.cpp) add deliveries,
   sell stock to cover debt, then end production. Queue notices in slot order
   and pause before pressure. Refresh merchant capacity across eligible powers
   after the last slot because later cities never read another power's trade
   capacity.

### Trade

[`TSimMgr`](../../decomp/src/game/ui_screens/TSimMgr.cpp) posts the civilian
phase and picks minor priorities before opening trade. A player may interrupt
trade repeatedly while civilians are due. The
[trade systems](../crates/imperialism-simulation/src/trade_phase/mod.rs)
run preparation once and reuse one ordered schedule for live offers.

1. [`TTradeMgr::StartTradePhase`](../../decomp/src/game/ui_widgets/TTradeMgr.cpp)
   resets ledgers and credits foreign companies before ministers place bids.
   Major bids, minor requests and partner choices each consume draws in
   ascending slot order. Minors consult prices, so each request can enter
   the tallies immediately. A partner can change an earlier supplier's
   bid, so tally all majors **after** the last partner choice.
2. Reprice the market and rank eligible seller and buyer pairs once. Retail
   inserts before exact ties. Reverse seller and buyer enumeration order
   before a stable sort to reproduce this. A boycott or war excludes a pair
   but the seller's supply still counts toward market history.
3. [`NextTradeDeal`](../../decomp/src/game/ui_widgets/TTradeMgr.cpp) visits
   manufactured goods, then processed goods, then raw materials. Read unsold
   stock and freight after the preceding settlement. Skip exhausted sellers.
   The [foreign ministers](../../decomp/src/game/nation/TForeignMinisterPersonalities.cpp)
   share Arms quotas across buyers. An ignored offer produces no record.
   A buyer who left the market records zero at price zero. A player who
   declines records zero at the offered price.
4. [`TGreatPower::ReplyToTradeOffer`](../../decomp/src/game/nation/TGreatPower.cpp)
   opens the Offer Sheet. The saved cursor already points past the displayed
   deal. Move the ranking, cursor, company yields and split counters into
   the continuation. On reply, resolve both saved slots to entities and
   resume at settlement, including for the last offer in the book.
5. [`SetDealResults`](../../decomp/src/game/ui_widgets/TTradeMgr.cpp) clears
   a withdrawn bid even on rejection. For a sale, charge the buyer, credit
   the seller, pay [company owners](../../decomp/src/game/nation/TMinor.cpp)
   at the old standing, then update relations and record the seller before
   the buyer. Clear outstanding offers and fold supply into historical maxima
   only after the entire book is exhausted. Delivery to stockpiles waits
   until after military planning and before the council ballot.

The [board observers](../crates/imperialism-simulation/src/player.rs) apply
edits to the active power's current ledger. A queued offer adjustment cannot
replace a newer bid. An order recalled above capacity can step down one unit
at a time. The Board of Trade, transport rows and Offer Sheet read demand
from the same capital components.

### Military missions

Each power has an ordered [queue of mission entities](../crates/imperialism-model/src/missions.rs).
An attack or a defense has an army, a naval mission has ships and an invasion
can have both. The beachhead shares its invasion's queue position. Save IDs
resolve to live assignments on load. New missions already have entities and
need no conversion through the save format.

1. [Initial defenses and advisory choices](../crates/imperialism-simulation/src/advisory_missions.rs)
   use the same province isolation test as a change of ownership. Advisory
   scoring reads garrison and fleet strengths once before any orders. Moving
   ships between task forces leaves their positions unchanged. Diplomacy and
   the CRT stream can change during orders, so finish each power's choices
   and orders before evaluating the next one.
2. [DoArmyMovement](../../decomp/src/game/military_ui/TDefenseMinister.cpp)
   walks the queue in order. An [invasion](../../decomp/src/game/military/TInvadeMission.cpp)
   gives its beachhead orders first. Its army acts only if the power has
   explored the target. [Combining forces](../../decomp/src/game/map/TNavyMission.cpp)
   can [free a force](../../decomp/src/game/navy/TTaskForce.cpp) referenced by
   another mission. Flush each order's changes before the next observer reads
   its assignment. A retired mission has no assignment to act on.
3. [Military cleanup](../../decomp/src/game/ui_screens/TSimMgr.cpp) computes
   pressure before any power replans. Sum mobile units in seniority order,
   then add militia in seniority order to preserve floating-point rounding.
   [Reassessment](../../decomp/src/game/nation/TAutoGreatPower.cpp) adopts
   unassigned militia into the first matching defense, reviews needs, removes
   obsolete missions and [ranks the surviving queue](../../decomp/src/game/ui_core/TSortedList.cpp)
   with CRT pivots. Even equal ranks can swap. Determine holds before
   releasing mobile units and ships.
4. Assign ships before army reinforcements, then plan development. Reinforcing
   one army changes its satisfaction without moving units or changing province
   strength. Rescore that army and advance an invasion's naval selection on
   each reinforcement. Compare fitness against the previous winner rounded
   to a float. Deliver purchases after all powers finish.

The turn schedule installs these systems once. The native driver and unit
tests use the same configurations at named retail stops. No per-power
schedule or current-power resource is needed. A power's choice triggers
orders on its living assignments. Review and reinforcement traverse the
eligible populations directly.

The Rust port still assigns free ships to the first eligible fleet in queue
order. Retail's general ship fitness and reassessment loop, beachhead transport
requirements and scattered-ship pressure need separate parity cases.

### Turn execution

[AdvanceGlobalTurnStateMachine](../../decomp/src/game/ui_screens/TSimMgr.cpp)
writes the next phase before opening a view. In
[AdvanceTurn](../crates/imperialism-simulation/src/turn_schedule.rs) the
phase check runs once for the group. A continuation blocks later groups.
The saved phase and continuation are sufficient to resume after a reload.

1. Town naming visits nation slots and each power's town list in order.
   Calculate resources and draw one suggestion on opening a dialog. Naming
   one town may expose another before military orders start.
2. Battle reports precede eliminations. Process empty major slots first,
   then landless minors in slot order. Finish notifications and removals
   before counting survivors. An eliminated player loses even if just one
   eligible power remains.
3. After city production, check human accounts from slot six down to zero.
   Post the deal book before applying sales and interest. Acknowledging a
   debt report consumes one notice. A bankruptcy opens the loss movie.
4. The council can redirect the next phase to victory or defeat. Only the
   season step decrements a positive cooldown and advances the tick.
5. Assemble newspaper pages before player rewards, acknowledge status flags
   after the rewards, then choose advice. Diplomatic ties may draw even if
   the winner gets no message. Publish the entire issue before suspending.
   Closing it runs the map step, including the idle civilian selection and
   the playlist draw when music is enabled.

### Opening, combat and research

The turn schedule now owns these three paths. None needs an exclusive
system to dispatch its work. A saved land battle or technology report
carries the information needed to continue after loading.

1. [PlaceCity](../../decomp/src/game/nation/TGreatPower.cpp) allocates
   transport from the same supply calculation used for later production.
   A random map grants civilians before the initial militia. They share a
   unit ID sequence. Complete each power's grants in slot order and let each
   recruit see tiles occupied by the last. A scenario supplies its own units.
2. [FormStacks and ResolveNextMove](../../decomp/src/game/military/TArmyMgr.cpp)
   visit garrisons by category and seniority. Preserve both list reversals,
   initiative draws and the retail stack sort. A tactical stop saves the
   remaining marches, their original sort order and provisional ownership.
   The next march uses survivors, including troops that just retreated.
3. [EndTacticalBattle](../../decomp/src/game/military/TArmyMgr.cpp) records
   the losses, redistributes units and awards experience. Apply deferred
   changes before reading garrisons again. A new encounter can be watched
   even if the last one was automatic. Once the marches are exhausted,
   [ChangeProvinceOwner](../../decomp/src/game/map/TMapMgr.cpp) transfers
   town markers in linked tile order, resolves losses, then adds the province
   to its new owner and plans its defense.
4. [CheckForAdvances](../../decomp/src/game/tactical_ui/TTechMgr.cpp)
   publishes discoveries in technology order. Only entries already on sale
   at the start of the phase can be purchased. Each treasury is independent.
   Apply grants by nation slot and technology ID. Automatic research can
   combine successive improvements into a single pass over owned land.
   The active player sees one advance per report. Continue with the next
   pending grant without charging again or repeating publication.
5. The shipyard retires obsolete ships in reverse roster order. Release
   assignments and replace the flagship and admiral before sharing experience
   with the survivors.

### Diplomacy

[TSimMgr](../../decomp/src/game/ui_screens/TSimMgr.cpp#L1014) posts trade
before diplomacy starts. A saved letter carries its recipient and proposal
index. A saved intervention carries both parties and the next ally slot.
Resuming rebuilds the force estimates from the live entities, consumes one
answer and skips planning, payments and the opening music request.

1. [ApplyDiplomacyInterNationStatesForTurn](../../decomp/src/game/military_ui/TDiplomacyMgr.cpp#L760)
   visits computer players from slot 6 down to 0. Higher slots can change a
   minor's favorite trade partner before lower slots act.
   [The foreign minister](../../decomp/src/game/nation/TForeignMinister.cpp#L363)
   ranks trading partners, treaty candidates and grant recipients separately.
   Equal entries draw from the CRT stream in list order. Colony boycotts can
   run after planning because they change colony trade with great powers,
   while the rankings consider independent countries.
2. [Military strength](../../decomp/src/game/nation/TGreatPower.cpp#L2415)
   uses totals by owner and the capital's capacity. Measure units, ships and
   directed borders once per pass. On annexation, transfer the minor's army
   total immediately. Evaluate alliances, wars and standings at the point of
   each decision. A peace offer also needs the other country's capital
   defenses. Index the garrisons and fleets only when such a letter exists.
3. Settle posted orders in ascending source and destination slots. Apply
   each grant's notice and standing before the policy in the same cell.
   A minor can join immediately, changing the next cell's terms. Credit all
   treasuries before the first reply. No intervening decision spends receipts.
   Colony transfers remove enemies before returning boycotted civilians to
   the first free home tiles in cycle order.
4. [ReplyToDiplomacyOffers](../../decomp/src/game/nation/TGreatPower.cpp#L1980)
   walks recipients and their sorted letters forward. Check the player's
   cooldown before matching policies. Renew recurring grants once at the end
   of each recipient's queue. Any signed treaty applies before the next letter.
5. [IssueDeclarationsOfWar](../../decomp/src/game/military_ui/TDiplomacyMgr.cpp#L966)
   consumes only the most recent declaration. Ask the defender's allies
   before the aggressor's allies. A minor instead appeals to its favorite
   independent power with an embassy. New declarations change relationships
   immediately and keep their announcements queued.
6. [Council ratings](../../decomp/src/game/military_ui/TDiplomacyMgr.cpp#L1052)
   use the same normalized population totals for the ballot, the newspaper
   and the status charts. Only the ballot draws for thresholds and ties.

### Naval execution

[CarryOutOrders](../../decomp/src/game/navy/TNavyMgr.cpp#L616) interleaves
four encounter passes with two kinds of movement. The turn schedule runs
patrols against blockades, blockades against sailing ships, sailing, shared
zone contacts, sailing ships against marines, then landings and repairs.
Only then can merchant traffic use the surviving escorts. Clear transient
orders and rebuild fleet markers last.

- Index defenders by zone in force order. A sailing force can meet a
  blockade at either end of its route, once if both ends coincide. Test
  established war from the defender's side. Stop a defeated attacker
  immediately. A suspended encounter keeps its original force IDs and
  the next pair of indices until that pass finishes.
- [Strategic combat](../../decomp/src/game/navy/TNavyMgr.cpp#L1622)
  computes both volleys before inflicting either loss. Borrow each fleet's
  members in toolbar order and update the surviving ships and flagship
  after each exchange. Despawning casualties at the pass boundary also
  clears their mission links and releases their admirals.
- [Convoys](../../decomp/src/game/navy/TNavyMgr.cpp#L995) visit home ports
  before foreign ports in nation, commodity and deal order. A refund or
  loss can cancel the other entry before its turn. Read its amount again.
  [Roll for every healthy escort](../../decomp/src/game/navy/TNavyMgr.cpp#L815)
  before testing the raiders in reverse fleet order. A raider that fights
  the escort has used its chance at that convoy.

### Strategic map and player orders

[NormalClick](../../decomp/src/game/ui_widgets/TWorldView.cpp#L507) gives
the army overlay first refusal, then civilians outside their own tool,
then the fleet markers. Hover and press use the same classification.
A press checks the current entities again before issuing an order.
The map owns the selection and observes the outcome.

- [CycleSelection](../../decomp/src/game/map/TMapUberPicture.cpp#L355)
  walks civilians, armies and fleets in order. Reset deferred orders
  on re-entry. [Civilian selection](../../decomp/src/game/city_ui/TCivMgr.cpp#L48)
  consumes the selected worker's completion once.
- [March orders](../../decomp/src/game/military/TArmyMgr.cpp#L1279)
  check the entire garrison and transport budget before moving anyone.
  [Cancelling a march](../../decomp/src/game/military/TArmyMgr.cpp#L1372)
  refunds distant domestic moves, redraws the remaining arrows in roster
  order and reactivates the pending garrison.
- [Fleet selection](../../decomp/src/game/navy/TOcean.cpp#L759) reuses the
  temporary force. [MaxOut and DropShips](../../decomp/src/game/navy/TTaskForce.cpp#L549)
  preserve toolbar ties and activate only available ships. Release
  unselected ships and elect a flagship before committing the force.
  [Recall](../../decomp/src/game/navy/TNavyMgr.cpp#L358) frees the newest
  matching forces first and then clears reservations.

### Scenario setup and recruitment

The [scenario loader](../crates/imperialism-simulation/src/scenario.rs) applies
literal values in script order and flushes commands between instructions.
[Scripted regiments and civilians](../../decomp/src/game/ui_screens/TSimMgr.cpp#L2196)
take their owner from the province or tile at that point. They share the unit
ID sequence. [Scripted depots and ports](../../decomp/src/game/ui_screens/TSimMgr.cpp#L2335)
use the same town and port systems as engineers. Retail refunds the construction
fee and omits the immediate supply trace, so the script leaves cash unchanged.

[Recruitment](../crates/imperialism-simulation/src/recruitment.rs) places opening,
scripted and trained civilians through the same system. The source determines
the spawn tile and stacking rules. The city phase records upgrade candidates
while totaling army upkeep. Consecutive upgrades preserve the original seniority,
including when a regiment becomes eligible for another upgrade in the same city.

### Review

Identify deleted orchestration and dependencies, the populations
processed directly, and the evidence for each ordering constraint. Compare
production code size, scans and allocations on the same inputs. Report the
native comparisons and campaign checkpoints separately, including any gaps.
Grouping an unchanged argument list into a `SystemParam` leaves the original
execution path in place.
