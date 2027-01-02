# MCP Sentinel | 600 zero-fee additions

These proposals extend existing Sentinel features. Each can use the current machine, Python standard library, local files, SQLite, browser APIs or existing project tooling. Connector exercises use local fixtures. No account, paid service, trial, hosted runner or usage quota is required. Development time, hardware capacity and existing license terms still apply.

See the [offline guide](OFFLINE.md) for implementation scope, examples and limitations. The original proposals below are retained for reference.

## Browse by area

- 001–020 [Config discovery](#config-discovery)
- 021–040 [Scan review](#scan-review)
- 041–060 [Config wrapping](#config-wrapping)
- 061–080 [Manifest review](#manifest-review)
- 081–100 [Lockfile maintenance](#lockfile-maintenance)
- 101–120 [Schema tooling](#schema-tooling)
- 121–140 [Gateway lifecycle](#gateway-lifecycle)
- 141–160 [Message handling](#message-handling)
- 161–180 [Traffic management](#traffic-management)
- 181–200 [Policy authoring](#policy-authoring)
- 201–220 [Policy evaluation](#policy-evaluation)
- 221–240 [Replay analysis](#replay-analysis)
- 241–260 [Human approvals](#human-approvals)
- 261–280 [Redaction](#redaction)
- 281–300 [Data lineage](#data-lineage)
- 301–320 [Audit investigation](#audit-investigation)
- 321–340 [SQLite operations](#sqlite-operations)
- 341–360 [Graph exploration](#graph-exploration)
- 361–380 [RBCO planning](#rbco-planning)
- 381–400 [Behavior analytics](#behavior-analytics)
- 401–420 [Local metrics](#local-metrics)
- 421–440 [Incident response](#incident-response)
- 441–460 [Offline connector testing](#offline-connector-testing)
- 461–480 [Command line](#command-line)
- 481–500 [Command Center](#command-center)
- 501–520 [Accessibility and localization](#accessibility-and-localization)
- 521–540 [Python SDK](#python-sdk)
- 541–560 [API contracts](#api-contracts)
- 561–580 [Evaluation and quality](#evaluation-and-quality)
- 581–600 [Learning and documentation](#learning-and-documentation)

## Config discovery

1. **Search diary** — Show why each candidate path was skipped.
2. **Portable roots** — Scan a relocated home directory.
3. **Workspace boundary** — Stop parent searches at a chosen folder.
4. **Alias grouping** — Collapse paths pointing to one config.
5. **Case collision report** — Identify names that merge on Windows.
6. **Profile inventory** — Separate editor profiles sharing one machine.
7. **Config freshness** — Sort discovered files by modification time.
8. **Root exclusions** — Skip generated workspace trees.
9. **Read budget** — Cap total bytes inspected per run.
10. **Discovery snapshots** — Track newly appearing config files.
11. **Orphan entries** — List servers referencing missing local scripts.
12. **Relative path preview** — Resolve commands under different working directories.
13. **Environment checklist** — List required variable names without values.
14. **Executable ambiguity** — Show competing local command locations.
15. **Path portability** — Flag machine-specific home prefixes.
16. **Config dialect hints** — Explain unfamiliar top-level server keys.
17. **Empty profile warning** — Distinguish empty configs from failed reads.
18. **Duplicate key locations** — Show both conflicting JSON lines.
19. **Encoding diagnosis** — Explain byte order marks and decoding errors.
20. **Discovery fixture builder** — Recreate folder layouts with empty placeholder files.

## Scan review

21. **Finding anchors** — Link findings to exact JSON pointers.
22. **Stable issue IDs** — Keep review notes across line shifts.
23. **Scan delta** — Separate introduced and resolved findings.
24. **Owner map** — Route local findings by folder prefix.
25. **Review queue** — Put unexamined severe findings first.
26. **Suppression expiry** — Resurface issues after a chosen date.
27. **Unused exceptions** — Identify suppressions matching nothing.
28. **Reason requirement** — Reject unexplained local exceptions.
29. **Rule glossary** — Explain each detector with synthetic examples.
30. **Evidence window** — Show masked context around matches.
31. **Unicode inspector** — Name invisible characters by code point.
32. **Visual name comparison** — Highlight differing characters in similar tool names.
33. **Permission matrix** — Compare declared access across servers.
34. **Finding clusters** — Group repeated issues by shared configuration.
35. **Scan coverage** — Count unreadable entries alongside reviewed ones.
36. **Severity rationale** — Show which signals raised each rating.
37. **Local annotations** — Keep reviewer notes outside source files.
38. **Retest shortcut** — Rerun one detector on one entry.
39. **False positive notebook** — Turn dismissed examples into regression cases.
40. **Change gate** — Fail only for newly introduced findings.

## Config wrapping

41. **Wrap preview** — Display proposed edits before writing.
42. **Selective wrapping** — Include servers by exact name.
43. **Nested proxy warning** — Detect existing wrapper chains.
44. **Restore journal** — Record original entries for selective undo.
45. **Concurrent edit guard** — Abort when the source changes mid-review.
46. **Formatting preservation** — Retain existing indentation and line endings.
47. **Atomic replacement** — Stage validated edits beside the target.
48. **Backup rotation** — Limit retained local config copies.
49. **Argument round trip** — Verify quoted arguments survive wrapping.
50. **Environment parity** — Compare forwarded variable names before saving.
51. **Interpreter check** — Confirm the selected Python path exists.
52. **Working directory retention** — Preserve relative script behavior.
53. **Alias preservation** — Keep display names stable through migration.
54. **Batch preflight** — Validate every selected file before changes.
55. **Interrupted migration recovery** — Identify unfinished writes on restart.
56. **Restore conflict viewer** — Compare later edits against saved entries.
57. **Wrapper version markers** — Identify entries needing migration.
58. **Config export** — Write transformed copies to a staging folder.
59. **Synthetic launch check** — Exercise wrapping with a bundled echo server.
60. **Migration receipt** — Record changed paths without command secrets.

## Manifest review

61. **Pin timeline** — Browse accepted versions per tool.
62. **Field history** — Track one schema property across revisions.
63. **Description word diff** — Highlight newly added instructions.
64. **Required field delta** — Identify callers needing new arguments.
65. **Enum growth alert** — Surface newly accepted choices.
66. **Range comparison** — Show widened numeric limits.
67. **Default change notice** — Explain effects on omitted inputs.
68. **Output contract pins** — Track changes to declared return schemas.
69. **Annotation history** — Compare read-only and destructive hints.
70. **Resource catalog snapshot** — Track additions to published resources.
71. **Prompt catalog diff** — Show changed prompt arguments.
72. **Tool disappearance watch** — Mark previously pinned tools now missing.
73. **Rename suggestions** — Pair removed and added tools by schema similarity.
74. **Review batches** — Group simultaneous changes by server.
75. **Pending pin inbox** — Hold candidate manifests separately from trusted ones.
76. **Pin comments** — Record why a revision was accepted.
77. **Stale review guard** — Invalidate approval when candidates change.
78. **Baseline comparison** — Compare two saved inventories offline.
79. **Manifest churn ranking** — Identify frequently changing tools.
80. **Pin recovery drill** — Practice restoring baselines in a temporary database.

## Lockfile maintenance

81. **Lock explanation** — Trace each entry to its source config.
82. **Frozen check** — Report drift without rewriting files.
83. **Partial refresh** — Update only named server entries.
84. **Merge assistant** — Reconcile disjoint edits from two lockfiles.
85. **Version converter** — Upgrade older lock formats into separate files.
86. **Unknown field retention** — Preserve extension metadata during updates.
87. **Determinism check** — Compare outputs from reordered input files.
88. **Path tokenization** — Replace local roots with portable placeholders.
89. **Platform overlays** — Store operating system differences separately.
90. **Unused lock report** — Find entries absent from current configs.
91. **Dependency summary** — Count servers sharing each launcher.
92. **Local script inventory** — Record referenced script sizes and timestamps.
93. **Lock redaction check** — Detect sensitive values before sharing.
94. **Conflict markers** — Explain unresolved version control artifacts.
95. **Lock size budget** — Warn about unexpectedly large inventories.
96. **Source precedence** — Explain which config supplied duplicate entries.
97. **Review digest** — Summarize launcher and argument changes.
98. **Historical lookup** — Find the first snapshot containing a server.
99. **Lock schema export** — Enable offline editor validation.
100. **Minimal lock fixture** — Extract one sanitized entry for bug reports.

## Schema tooling

101. **Schema outline** — Render nested fields as a collapsible tree.
102. **Example generator** — Build minimal valid calls for supported constraints.
103. **Boundary examples** — Generate values at declared limits.
104. **Contradiction lint** — Find minimums exceeding maximums.
105. **Impossible enums** — Flag options incompatible with declared types.
106. **Required typo hints** — Suggest similarly named declared properties.
107. **Local reference map** — Draw links among schema definitions.
108. **Cycle viewer** — Explain recursive definitions without expanding forever.
109. **Unused definitions** — Identify unreachable local schema fragments.
110. **Branch overlap examples** — Show inputs matching multiple alternatives.
111. **Validation trace** — Explain which branch rejected an argument.
112. **Unknown keyword report** — List constraints the validator ignores.
113. **Default validation** — Check suggested values against field rules.
114. **Example validation** — Check embedded samples during scanning.
115. **Depth estimate** — Warn about deeply nested forms.
116. **Field search** — Find properties across tool schemas.
117. **Format inventory** — List custom string formats requiring interpretation.
118. **Nullable comparison** — Distinguish omitted fields from explicit nulls.
119. **Schema flattening** — Export field paths for spreadsheet review.
120. **Compatibility corpus** — Retest saved valid calls against proposed schemas.

## Gateway lifecycle

121. **Startup timeline** — Attribute startup delay to individual phases.
122. **Handshake transcript** — Summarize negotiated features with values masked.
123. **Version mismatch guide** — Explain incompatible protocol selections.
124. **Readiness deadline** — Bound waiting for initialization.
125. **Idle shutdown** — Release unused child processes.
126. **Drain mode** — Finish pending calls before stopping.
127. **Shutdown report** — List calls left unfinished.
128. **Restart budget** — Stop repeated child crash loops.
129. **Exit code guide** — Translate common child termination statuses.
130. **Stderr folding** — Collapse identical diagnostic messages.
131. **Diagnostic ring buffer** — Retain only recent child warnings.
132. **Process labels** — Associate child identifiers with server aliases.
133. **Environment preview** — Show inherited variable names at launch.
134. **Startup checklist** — Validate local prerequisites before spawning.
135. **Session bookmarks** — Mark interesting moments during debugging.
136. **Lifecycle export** — Save state transitions as newline JSON.
137. **Offline simulator** — Animate startup using recorded timings.
138. **Pause intake** — Temporarily suspend new calls during maintenance.
139. **Drain countdown** — Show remaining graceful shutdown time.
140. **Cleanup assertions** — Detect leftover handles in lifecycle tests.

## Message handling

141. **Request pairing** — Match responses with outstanding request IDs.
142. **Duplicate ID diagnostics** — Explain collisions among active requests.
143. **Late reply counter** — Count results arriving after cancellation.
144. **Notification ledger** — Summarize messages that expect no reply.
145. **Progress inspector** — Associate updates with original operations.
146. **Progress monotonicity** — Flag unexpected backward progress.
147. **Cancellation timeline** — Measure delay between cancellation and termination.
148. **Frame size histogram** — Reveal unusually large message classes.
149. **Partial frame deadline** — Bound waiting for incomplete messages.
150. **Malformed frame summary** — Group parsing errors without retaining payloads.
151. **Method catalog** — List observed methods by direction.
152. **Capability mismatch log** — Identify calls outside negotiated features.
153. **Cursor cycle guard** — Stop repeated pagination cursors.
154. **Page completeness report** — Indicate when inventory collection stopped early.
155. **Ordering inspector** — Highlight messages preceding initialization.
156. **Error code dictionary** — Explain observed protocol errors locally.
157. **Result shape check** — Identify replies containing both result and error.
158. **Trace minimizer** — Remove unrelated exchanges from synthetic reproductions.
159. **Message sequence diagram** — Render caller and server exchanges in SVG.
160. **Protocol transcript validator** — Check saved sessions without launching servers.

## Traffic management

161. **Queue age display** — Show how long pending calls waited.
162. **Fair scheduling** — Rotate among busy local sessions.
163. **Per-tool concurrency** — Limit overlapping expensive operations.
164. **Queue byte ceiling** — Bound memory occupied by waiting calls.
165. **Burst chart** — Plot short spikes hidden by averages.
166. **Deadline inheritance** — Carry remaining time through policy evaluation.
167. **Expired queue cleanup** — Drop requests whose deadlines passed.
168. **Capacity simulator** — Estimate queue growth using recorded durations.
169. **Slow consumer alarm** — Surface blocked output streams.
170. **Retry eligibility** — Explain which operations permit safe retries.
171. **Retry timeline** — Display accumulated retry delays.
172. **Backoff preview** — Plot configured delay schedules.
173. **Rate window inspector** — Show when local allowances replenish.
174. **Quota attribution** — Identify tools consuming shared capacity.
175. **Quiet hours** — Schedule lower concurrency during local work.
176. **Interactive reserve** — Keep capacity available for manual approvals.
177. **Overload receipt** — Explain why a request was deferred.
178. **Queue cancellation** — Remove waiting work by request ID.
179. **Throughput comparison** — Compare two scheduling settings offline.
180. **Starvation warning** — Identify sessions repeatedly passed over.

## Policy authoring

181. **Rule templates** — Scaffold common local access decisions.
182. **Rule identifiers** — Keep policy references stable across edits.
183. **Inline rationale** — Attach explanations to individual rules.
184. **Policy outline** — Group rules by subject and resource.
185. **Syntax caret** — Point directly to malformed expressions.
186. **Variable dictionary** — Describe available evaluation inputs.
187. **Field autocomplete** — Suggest known tool argument paths.
188. **Literal type checks** — Flag comparisons between incompatible values.
189. **Dead branch detection** — Find conditions that cannot be satisfied.
190. **Shadowed rule warnings** — Identify earlier rules masking later ones.
191. **Overlap matrix** — Show rules affecting the same tools.
192. **Wildcard preview** — Expand patterns against local inventory.
193. **Missing owner lint** — Identify rules lacking maintainers.
194. **Expiry calendar** — Group temporary rules by retirement date.
195. **Unused group report** — Find named sets referenced nowhere.
196. **Include tree** — Show dependencies between policy files.
197. **Include cycle diagnostics** — Print circular import chains.
198. **Policy formatter** — Normalize spacing while preserving comments.
199. **Policy snippets** — Save reusable conditions in local files.
200. **Draft autosave** — Recover unfinished edits after closing the editor.

## Policy evaluation

201. **Decision walkthrough** — Show matched conditions in evaluation order.
202. **Missing context panel** — Explain absent attributes affecting decisions.
203. **Origin links** — Jump from a decision to its rule.
204. **Decision truth table** — Enumerate small boolean policy combinations.
205. **Scenario editor** — Change synthetic inputs and recalculate results.
206. **Rule hit counters** — Identify rarely exercised conditions.
207. **Fallback dashboard** — Count decisions relying on defaults.
208. **Conflict trace** — Explain precedence among competing outcomes.
209. **Policy timing** — Measure evaluation cost per rule.
210. **Snapshot labels** — Associate decisions with precise policy versions.
211. **Context diff** — Highlight inputs that changed between decisions.
212. **Time travel evaluation** — Test schedules at a chosen local timestamp.
213. **Timezone preview** — Show effective hours across configured offsets.
214. **Threshold explorer** — Compare outcomes around numeric boundaries.
215. **Group expansion** — Explain inherited subject memberships.
216. **Scope viewer** — Show effective resources for a selected identity.
217. **Decision bookmarks** — Save representative outcomes for review.
218. **Expected outcome files** — Store policy examples as executable assertions.
219. **Compiler parity check** — Compare compiled decisions against reference fixtures.
220. **Decision vocabulary lint** — Catch inconsistent action names across packs.

## Replay analysis

221. **Replay cohorts** — Filter historical calls by tool and time.
222. **Transition grid** — Count movements between decision categories.
223. **First divergence** — Locate the earliest changed outcome.
224. **Changed rule ranking** — Attribute decision changes to edited rules.
225. **Missing data score** — Count events lacking replay inputs.
226. **Replay checkpoints** — Resume interrupted comparisons from saved offsets.
227. **Seeded sampling** — Reproduce a smaller review sample.
228. **Rare outcome preservation** — Keep uncommon decisions in reduced samples.
229. **Multi-policy tournament** — Compare several candidates against one history.
230. **Approval workload estimate** — Count additional manual reviews per candidate.
231. **Replay calendar** — Show dates most affected by changes.
232. **Scenario weights** — Emphasize important workflows in comparisons.
233. **Regression budgets** — Reject excessive newly denied routine operations.
234. **Replay exclusions** — Document omitted events and reasons.
235. **Replay provenance** — Save input ranges and settings alongside results.
236. **Side effect assertion** — Verify replay never launches actual tools.
237. **Synthetic gap filling** — Add labeled examples for unobserved cases.
238. **Replay slices** — Split long histories into comparable intervals.
239. **Change narratives** — Describe representative transitions in plain language.
240. **Golden replay suite** — Preserve approved comparison outcomes for future releases.

## Human approvals

241. **Queue triage** — Sort pending requests by consequence and age.
242. **Expiry countdown** — Display remaining review time.
243. **Approval context card** — Summarize caller, tool and intended effect.
244. **Argument change view** — Compare a request with its previous submission.
245. **Reviewer checklist** — Attach tool-specific questions before approval.
246. **Reason presets** — Standardize common rejection explanations.
247. **Return for clarification** — Request missing context without granting access.
248. **Decision undo draft** — Let reviewers revise unsent responses.
249. **Stale context warning** — Flag policy changes during review.
250. **Claim indicator** — Show who is reviewing each item.
251. **Handoff notes** — Preserve context across reviewer changes.
252. **Duplicate request grouping** — Cluster repeated prompts while keeping decisions separate.
253. **Review accessibility mode** — Present one request at a time.
254. **Approval receipt** — Save a masked summary for the requester.
255. **Review latency breakdown** — Separate waiting time from active review.
256. **Abandoned review report** — Find claimed items without decisions.
257. **Reviewer workload chart** — Compare pending counts across local reviewers.
258. **Training queue** — Practice decisions on fictional requests.
259. **Approval consistency report** — Compare outcomes for similar historical cases.
260. **Review pause** — Defer nonurgent prompts without granting them.

## Redaction

261. **Mask preview** — Show sanitized output beside synthetic input.
262. **Field-specific masking** — Select replacement styles by JSON path.
263. **Placeholder legend** — Explain categories behind replacement tokens.
264. **Redaction counts** — Summarize removed values by detector.
265. **Overlap resolver** — Explain which mask wins overlapping matches.
266. **Structured output checks** — Confirm sanitized JSON still parses.
267. **Multiline fixtures** — Test masking across line boundaries.
268. **Chunk boundary tests** — Compare streamed masking with whole-message results.
269. **Nested format support** — Sanitize JSON embedded in text fields.
270. **URL cleanup** — Strip sensitive query values from diagnostics.
271. **Path anonymization** — Replace local usernames in displayed filenames.
272. **Header visibility rules** — Display only approved diagnostic headers.
273. **Consistent pseudonyms** — Reuse temporary labels within one report.
274. **Mask length controls** — Avoid revealing original value lengths.
275. **Redaction budget** — Limit retained snippets during inspection.
276. **Detector timing report** — Identify expensive masking rules.
277. **Overmask review** — Mark harmless synthetic strings incorrectly hidden.
278. **Export preflight** — Scan generated artifacts before local sharing.
279. **Redaction coverage map** — Show which output channels apply masking.
280. **Mask idempotence tests** — Ensure repeated sanitization preserves existing placeholders.

## Data lineage

281. **Label origin viewer** — Trace sensitivity labels to initial events.
282. **Field lineage** — Follow labels through individual JSON properties.
283. **Merge explanations** — Show how multiple labels combine.
284. **Label dictionary** — Document local sensitivity categories.
285. **Unknown label queue** — Surface categories missing definitions.
286. **Propagation timeline** — Show when data crossed server boundaries.
287. **Lineage bookmarks** — Save important data journeys.
288. **Fan-out counter** — Count downstream consumers per source.
289. **Flow matrix** — Compare source categories with destination classes.
290. **Lineage depth budget** — Bound traversal on large histories.
291. **Cycle compression** — Collapse repeated transfers into one visual loop.
292. **Missing link markers** — Identify incomplete event relationships.
293. **Label lifetime report** — Measure how long classifications persist.
294. **Transformation notes** — Describe operations changing data classification.
295. **Release justification** — Record why a label was removed.
296. **Synthetic flow builder** — Connect fictional tools to test propagation.
297. **Lineage comparison** — Compare paths before and after policy changes.
298. **Sensitive branch filter** — Hide unrelated nodes during investigation.
299. **Flow evidence export** — Save selected event references without values.
300. **Propagation assertions** — Test expected labels after each workflow step.

## Audit investigation

301. **Case folders** — Collect event references for one investigation.
302. **Time anchors** — Jump to the nearest recorded event.
303. **Relative timeline** — Display elapsed time from a selected incident.
304. **Event neighbors** — Inspect activity immediately surrounding a decision.
305. **Correlation search** — Follow one request through multiple components.
306. **Saved queries** — Reuse common investigation filters.
307. **Filter chips** — Remove individual search constraints quickly.
308. **Event bookmarks** — Flag records without modifying the ledger.
309. **Private case notes** — Store investigator comments in a sidecar.
310. **Timeline gaps** — Highlight unusual intervals without recorded events.
311. **Clock regression report** — Identify timestamps moving backward.
312. **Event type histogram** — Reveal changes in activity composition.
313. **Session reconstruction** — Group related events into reviewable sequences.
314. **Case handoff export** — Package sanitized references and open questions.
315. **Evidence index** — List source ranges behind each case summary.
316. **Verification history** — Track prior ledger check outcomes.
317. **Verification progress** — Show rows processed during long checks.
318. **Read-only viewer** — Inspect archived copies without initializing tables.
319. **Audit field guide** — Explain event fields by schema version.
320. **Query cost preview** — Show SQLite query plans for saved filters.

## SQLite operations

321. **Storage breakdown** — Estimate space used by each local table.
322. **Growth forecast** — Project disk consumption from recent writes.
323. **Free space warning** — Warn before configured headroom disappears.
324. **Busy time tracker** — Measure delays waiting for database locks.
325. **Write latency chart** — Plot commit durations by operation.
326. **Checkpoint monitor** — Display pending write-ahead log pages.
327. **Backup scheduler** — Create snapshots while Sentinel runs.
328. **Backup catalog** — List local copies with dates and sizes.
329. **Restore rehearsal** — Open backups in an isolated temporary folder.
330. **Schema comparison** — Compare live tables with expected definitions.
331. **Migration dry run** — Apply upgrades to a disposable copy.
332. **Migration journal** — Track completed database upgrade steps.
333. **Compatibility guard** — Explain files created by newer releases.
334. **Index inventory** — List indexes and covered columns.
335. **Foreign key report** — Summarize broken relationships in snapshots.
336. **Database health history** — Trend results of SQLite consistency checks.
337. **Archive partition planner** — Estimate monthly export sizes.
338. **Snapshot naming rules** — Avoid collisions between simultaneous backups.
339. **Reader duration tracking** — Identify prolonged read transactions.
340. **Storage benchmark** — Measure local performance using disposable synthetic rows.

## Graph exploration

341. **Neighborhood lens** — Expand one relationship hop at a time.
342. **Reverse reachability** — List upstream callers of a sensitive node.
343. **Path alternatives** — Compare several routes between selected nodes.
344. **Edge provenance** — Show which observations established a relationship.
345. **Graph timeline** — Browse successive inventory snapshots.
346. **Node change badges** — Highlight newly connected entities.
347. **Isolated node report** — Find assets without observed relationships.
348. **Component explorer** — Separate disconnected groups for easier inspection.
349. **Cycle catalog** — List mutually reachable tool clusters.
350. **Shared credential view** — Group tools by credential reference.
351. **Hub ranking** — Identify heavily connected intermediary servers.
352. **Layered layout** — Arrange agents, tools and data in columns.
353. **Pinned coordinates** — Keep selected nodes fixed during layout changes.
354. **Graph minimap** — Navigate large diagrams without losing orientation.
355. **Edge type toggles** — Hide irrelevant relationship categories.
356. **Path narration** — Describe selected routes in plain language.
357. **Graph bookmarks** — Save focused neighborhoods and display settings.
358. **GraphML export** — Make local graph data portable.
359. **Accessible adjacency table** — Present relationships without a visual diagram.
360. **Graph fixture language** — Describe small test networks in simple text.

## RBCO planning

361. **Utility worksheet** — Assign local importance scores to workflows.
362. **Protected paths** — Preserve required workflows during optimization.
363. **Cut rationale** — Explain each recommended relationship removal.
364. **Tradeoff curve** — Plot remaining exposure against lost utility.
365. **Budget slider** — Recalculate proposals under different change limits.
366. **Scenario presets** — Save alternative business priorities.
367. **Weight sensitivity** — Show recommendations affected by small weight changes.
368. **Proposal comparison** — Highlight shared and unique cuts.
369. **Unreachable goal diagnosis** — Explain incompatible optimization constraints.
370. **Residual path viewer** — Show routes remaining after proposed changes.
371. **Utility loss breakdown** — Attribute estimated impact to individual workflows.
372. **Cut redundancy report** — Flag changes adding no measured benefit.
373. **Manual cut sandbox** — Test reviewer selections against the same graph.
374. **Optimization trace** — Record progress across solver iterations.
375. **Runtime ceiling** — Return labeled partial results at a deadline.
376. **Tie explanation** — Show equally scored candidate changes.
377. **Stability report** — Compare proposals across nearby graph snapshots.
378. **Constraint import** — Load planning assumptions from local JSON.
379. **Implementation sequence** — Order proposed cuts by dependencies.
380. **Plan acceptance tests** — Confirm required paths survive simulated changes.

## Behavior analytics

381. **Warmup indicator** — Show observations needed for a baseline.
382. **Baseline freeze** — Preserve a reference period during investigation.
383. **Seasonal comparison** — Compare activity with matching weekdays.
384. **Hour profile** — Display typical call counts by local hour.
385. **Median deviation display** — Explain unusual durations using robust statistics.
386. **New tool watch** — Highlight first use within established sessions.
387. **Sequence summary** — List frequently adjacent tool calls.
388. **Dormancy report** — Identify tools returning after long inactivity.
389. **Argument size trends** — Track payload growth without storing content.
390. **Error streaks** — Group consecutive failures by tool.
391. **Session length distribution** — Compare short and long workflows.
392. **Baseline exclusions** — Omit labeled maintenance windows from training.
393. **Drift timeline** — Show when normal activity levels changed.
394. **Peer grouping** — Compare tools serving similar declared roles.
395. **Confidence labels** — Distinguish sparse observations from established patterns.
396. **Alert explanation** — Show observed values beside expected ranges.
397. **Threshold rehearsal** — Estimate alert counts against saved history.
398. **Feedback ledger** — Record reviewer classifications of unusual events.
399. **Baseline portability** — Export aggregate statistics without event bodies.
400. **Reset preview** — Show affected profiles before clearing learned state.

## Local metrics

401. **Metric dictionary** — Describe units and collection intervals.
402. **Series budget** — Cap distinct label combinations in memory.
403. **Cardinality ranking** — Identify labels creating excessive series.
404. **Counter reset markers** — Explain drops caused by restarts.
405. **Missing sample shading** — Distinguish gaps from measured zeroes.
406. **Percentile bands** — Show typical and tail latency together.
407. **Local objectives** — Define performance targets in a file.
408. **Error allowance meter** — Track permitted failures remaining this period.
409. **Rolling window selector** — Switch between recent and longer trends.
410. **Snapshot comparison** — Compare metrics before and after configuration changes.
411. **Outlier exemplars** — Link slow measurements to masked event references.
412. **Scrape preview** — Inspect locally rendered metrics without a collector.
413. **Label cleanup** — Replace unstable identifiers with bounded categories.
414. **Collection overhead** — Measure time spent gathering metrics.
415. **Memory footprint panel** — Show space used by retained observations.
416. **Downsampling tiers** — Keep coarse older data alongside recent detail.
417. **Sparkline output** — Display terminal trends using text characters.
418. **Units switcher** — Convert latency charts between seconds and milliseconds.
419. **Metric fixture generator** — Produce repeatable trends for dashboard testing.
420. **Objective history** — Record when local performance targets changed.

## Incident response

421. **Incident drafts** — Turn selected alerts into editable local records.
422. **Severity calculator** — Apply documented local impact criteria.
423. **Incident owner** — Assign responsibility in the local case list.
424. **Status transitions** — Record investigation milestones with timestamps.
425. **Containment checklist** — Track completed actions and outstanding work.
426. **Impact inventory** — Collect affected tools and sessions automatically.
427. **Incident clock** — Display time since initial detection.
428. **Related incident suggestions** — Find earlier cases sharing affected assets.
429. **Duplicate incident linking** — Preserve separate reports under one investigation.
430. **Action journal** — Record operator interventions alongside events.
431. **Recovery criteria** — Define checks required before closure.
432. **Closure review** — Flag unresolved tasks before archiving.
433. **Postmortem generator** — Populate a Markdown report from case history.
434. **Follow-up tracker** — List corrective actions and due dates.
435. **Recurrence chart** — Count repeated incidents by contributing factor.
436. **Runbook links** — Open relevant repository instructions from incidents.
437. **Exercise mode** — Keep simulated incidents separate from real records.
438. **Shift summary** — List changes since the previous handoff.
439. **Incident archive search** — Find closed cases by affected component.
440. **Response duration report** — Compare detection, containment and recovery intervals.

## Offline connector testing

441. **Loopback receiver** — Capture synthetic deliveries on localhost.
442. **File outbox** — Inspect pending messages without network access.
443. **Payload templates** — Generate fictional events matching connector formats.
444. **Header comparison** — Compare sanitized requests against fixture expectations.
445. **Response scripts** — Return predefined local response sequences.
446. **Delay simulator** — Test behavior during slow acknowledgments.
447. **Connection interruption fixture** — Exercise recovery from interrupted local transfers.
448. **Delivery order assertions** — Check ordering under concurrent retries.
449. **Duplicate delivery counter** — Detect repeated synthetic event identifiers.
450. **Batch split preview** — Show how large deliveries become smaller requests.
451. **Retry budget calculator** — Estimate maximum attempts over a chosen period.
452. **Dead letter explorer** — Browse failed local deliveries by cause.
453. **Replay selection preview** — List messages selected for simulated redelivery.
454. **Queue persistence test** — Confirm pending fixtures survive restart.
455. **Connector contract snapshots** — Detect unintended payload format changes.
456. **Mapping editor** — Translate event fields into local output templates.
457. **Missing field report** — Identify unmapped required destination fields.
458. **Offline routing diagram** — Show configured destinations without contacting them.
459. **Network isolation test** — Fail tests attempting nonlocal connections.
460. **Connector teardown check** — Verify fixture listeners release their ports.

## Command line

461. **Guided command builder** — Assemble commands from local menu choices.
462. **Command examples** — Show realistic offline usage in subcommand help.
463. **Typo suggestions** — Recommend nearby names for unknown commands.
464. **Shell completion generator** — Produce scripts from parser definitions.
465. **Standard input support** — Accept piped configs for isolated scans.
466. **Output field selector** — Print only chosen result columns.
467. **Stable exit guide** — Document machine-readable failure categories.
468. **Plain terminal mode** — Disable color and cursor movement.
469. **Width-aware tables** — Wrap long values on narrow screens.
470. **Progress to stderr** — Keep structured standard output parseable.
471. **Quiet success** — Suppress routine messages in local scripts.
472. **Configuration origins** — Explain effective options and their sources.
473. **Profile switching** — Reuse named local option sets.
474. **Command timing** — Summarize elapsed time by execution stage.
475. **Interrupted run summary** — Preserve partial progress after keyboard cancellation.
476. **Output overwrite guard** — Protect existing report files from accidental replacement.
477. **Offline manual** — Search bundled instructions from the terminal.
478. **Environment doctor** — Diagnose missing directories and incompatible runtimes.
479. **Reproduction command** — Print a sanitized command matching current settings.
480. **Interactive result pager** — Browse long reports without external utilities.

## Command Center

481. **Command palette** — Jump directly to tools and views.
482. **Local layouts** — Save dashboard arrangements per browser.
483. **Panel resizing** — Allocate more space to dense tables.
484. **Focus view** — Expand one panel for investigation.
485. **Cross-panel filters** — Apply one time range throughout the dashboard.
486. **Filter history** — Restore previous investigation views.
487. **Data freshness badges** — Show when each panel last updated.
488. **Pause live updates** — Keep rows stationary during review.
489. **Buffered update count** — Show incoming changes while paused.
490. **Offline snapshot mode** — Browse exported dashboard data locally.
491. **Side-by-side sessions** — Compare two session timelines on one screen.
492. **Table column chooser** — Hide irrelevant fields during review.
493. **Sticky identifiers** — Keep tool names visible while scrolling horizontally.
494. **Virtualized rows** — Render only visible records in long tables.
495. **Density preference** — Adjust spacing for different screen sizes.
496. **Empty state guidance** — Explain how to populate unused panels.
497. **Local error details** — Reveal sanitized causes behind failed widgets.
498. **Print layouts** — Format selected dashboard sections for paper.
499. **View reset** — Restore default layouts without clearing records.
500. **Keyboard shortcut overlay** — Display available actions for the current screen.

## Accessibility and localization

501. **Skip links** — Move directly past repeated navigation.
502. **Focus restoration** — Return keyboard focus after dialogs close.
503. **Reduced motion** — Honor browser preferences for minimal animation.
504. **Contrast checker** — Test dashboard theme pairs locally.
505. **Noncolor severity cues** — Pair status colors with shapes and text.
506. **Screen reader summaries** — Describe chart trends in short sentences.
507. **Live announcement throttling** — Prevent event bursts overwhelming assistive readers.
508. **Zoom reflow tests** — Check controls at enlarged text sizes.
509. **Touch target audit** — Identify closely spaced interactive controls.
510. **Keyboard graph traversal** — Move between connected nodes using arrow keys.
511. **Accessible table sorting** — Announce active columns and sort direction.
512. **Error summary links** — Jump directly to invalid form fields.
513. **Persistent tooltips** — Allow explanations to remain visible while reading.
514. **Text spacing controls** — Adjust line height independently of font size.
515. **Translation catalog** — Move interface strings into editable local dictionaries.
516. **Missing translation checks** — Report untranslated interface keys.
517. **Pseudo-localization** — Test layouts with artificially expanded labels.
518. **Bidirectional layout preview** — Inspect right-to-left navigation and tables.
519. **Locale-aware numbers** — Format counts using browser preferences.
520. **Unambiguous date mode** — Display sortable dates with explicit offsets.

## Python SDK

521. **Typed decision objects** — Expose documented fields through dataclasses.
522. **Context-managed sessions** — Close local connections automatically.
523. **Iterator pagination** — Retrieve result pages only as needed.
524. **Async adapter** — Run blocking calls through standard asyncio helpers.
525. **Deadline parameter** — Share one time budget across SDK operations.
526. **Structured exceptions** — Distinguish validation failures from transport errors.
527. **Request hooks** — Inspect sanitized metadata before dispatch.
528. **Response hooks** — Measure result processing without editing callers.
529. **In-memory transport** — Test client code without a running gateway.
530. **Fixture recorder** — Save sanitized interactions for local tests.
531. **Policy test helper** — Assert expected decisions in unittest cases.
532. **Batch decision helper** — Evaluate collections with indexed results.
533. **Dataclass conversion** — Convert supported records to plain JSON structures.
534. **Unknown field preservation** — Retain newer response attributes during conversion.
535. **Local config loader** — Read client defaults from a named file.
536. **Correlation context** — Carry request references across nested operations.
537. **Streaming event reader** — Iterate newline-delimited audit exports efficiently.
538. **SDK compatibility matrix** — List methods supported by local API snapshots.
539. **Example runner** — Execute bundled examples against fictional responses.
540. **Resource leak warnings** — Identify client sessions left open in tests.

## API contracts

541. **Route inventory check** — Compare implemented routes with bundled OpenAPI paths.
542. **Operation ID lint** — Catch duplicate client method identifiers.
543. **Response example library** — Supply sanitized examples for each status.
544. **Contract change report** — Highlight removed fields and changed types.
545. **Parameter consistency** — Find conflicting definitions of shared query options.
546. **Error envelope guide** — Document predictable fields across failure responses.
547. **Pagination examples** — Demonstrate empty, intermediate and final pages.
548. **Content type tests** — Verify local responses declare expected formats.
549. **Method coverage map** — Identify endpoints lacking contract tests.
550. **Schema reference audit** — Detect unresolved links in API definitions.
551. **Offline API explorer** — Render bundled operations in a static page.
552. **Request preview** — Build sample HTTP messages without sending them.
553. **Client parity report** — Compare methods exposed by both SDKs.
554. **TypeScript declaration generator** — Derive local types from supported schema constructs.
555. **Shared SDK fixtures** — Check both clients against identical JSON records.
556. **Optional field tests** — Verify clients handle missing response properties.
557. **Deprecation inventory** — List operations marked for eventual retirement.
558. **Response size tracker** — Compare fixture sizes between releases.
559. **Contract snapshot labels** — Link documentation versions to saved API definitions.
560. **Route example tests** — Exercise documented examples against a loopback server.

## Evaluation and quality

561. **Seed registry** — Preserve random seeds for reproducible failures.
562. **Fixture provenance** — Record how synthetic cases were created.
563. **Case taxonomy** — Group evaluations by expected control behavior.
564. **Coverage heatmap** — Show untested combinations of controls and outcomes.
565. **Benign corpus** — Measure unnecessary blocks on routine workflows.
566. **Confusion matrix** — Separate missed detections from false alarms.
567. **Per-category scores** — Prevent common cases obscuring weaker categories.
568. **Confidence intervals** — Show sampling uncertainty around benchmark rates.
569. **Flaky case tracker** — Identify examples producing inconsistent outcomes.
570. **Failure shrinking** — Reduce synthetic failing inputs to smaller reproductions.
571. **Fixture deduplication** — Detect equivalent cases after normalization.
572. **Test sharding** — Split cases deterministically across local processes.
573. **Slow test inventory** — Rank cases by accumulated runtime.
574. **Temporary directory checks** — Detect files left behind by test runs.
575. **Fake clock** — Test timeout behavior without real delays.
576. **Deterministic event ordering** — Stabilize concurrent fixture comparisons.
577. **Performance baseline files** — Compare timings on the same machine.
578. **Memory regression checks** — Track peak allocations with tracemalloc.
579. **Evaluation report diff** — List cases changing outcome between runs.
580. **Offline release rehearsal** — Run selected checks without hosted automation.

## Learning and documentation

581. **Five-minute sandbox** — Launch a fictional workspace in a temporary directory.
582. **Architecture walkthrough** — Trace one call through gateway and audit modules.
583. **Annotated config gallery** — Explain common local setup choices.
584. **Decision glossary** — Define Sentinel terms with project examples.
585. **Troubleshooting tree** — Navigate symptoms toward relevant local checks.
586. **Manifest change tutorial** — Practice reviewing a fictional schema update.
587. **Policy workshop** — Progress from basic rules to scoped exceptions.
588. **Audit investigation exercise** — Reconstruct a fictional incident from sample events.
589. **Graph reading lesson** — Explain relationship directions using a tiny network.
590. **RBCO worked example** — Calculate a small utility tradeoff by hand.
591. **Privacy map** — Document what each component stores locally.
592. **Uninstall checklist** — Identify generated files and reversible configuration changes.
593. **Contributor starter tasks** — Link small improvements to relevant modules.
594. **Module ownership guide** — Describe responsibilities and boundaries between packages.
595. **Documentation link checker** — Verify relative references without internet access.
596. **Snippet verification** — Execute designated safe examples in temporary workspaces.
597. **Terminology consistency check** — Flag conflicting names across guides.
598. **Release note builder** — Group local change fragments by subsystem.
599. **Offline documentation search** — Build a keyword index from repository Markdown.
600. **Learning progress file** — Resume completed exercises across local sessions.
