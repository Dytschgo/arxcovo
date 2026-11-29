import {
  CATALOG, detailText, experimentResult, fitness, formatNumber, formatSecondsAside, metricsByArea, recentExperiments, shortCommit, targetText,
  type Baseline, type Direction, type Experiment, type ExperimentResult, type Metric,
} from '../health';
import { BUILT_SNAPSHOT, type HealthSnapshot, type SnapshotRevision } from '../healthSnapshot';
import { Icon } from '../icons';
import { Empty, NullValue, Page, StatusWord, Tile, type StatusLook } from '../ui';

export const RECENT_LIMIT = 20;

const RESULT_STATUS: Record<ExperimentResult, StatusLook> = {
  kept: { icon: 'check', word: 'kept', tone: 'plain' },
  reverted: { icon: 'back', word: 'reverted', tone: 'off' },
  dropped: { icon: 'ban', word: 'dropped', tone: 'off' },
};

function DirectionWord({ direction }: { direction: Direction }) {
  return (
    <span className="dir" data-direction={direction}>
      <Icon name={direction === 'lower' ? 'down' : 'up'} />
      {direction} is better
    </span>
  );
}

function Commit({ commit }: { commit: string }) {
  return <code className="commit" title={commit}><span className="visually-hidden">commit </span>{shortCommit(commit)}</code>;
}

function MetricCard({ metric }: { metric: Metric }) {
  const id = `metric-${metric.id}`;
  const target = targetText(metric);
  const detail = detailText(metric);
  const aside = formatSecondsAside(metric);
  return (
    <li>
      <article className="metric" data-status={metric.status} aria-labelledby={id}>
        <header className="metric-head">
          <h3 id={id}>{CATALOG[metric.id].label}</h3>
          <code className="metric-id">{metric.id}</code>
        </header>
        {metric.status === 'measured'
          ? (
            <p className="metric-value">
              <b>{formatNumber(metric.value)}</b>
              <span className="metric-unit">{metric.unit}</span>
              {aside ? <span className="metric-aside">({aside})</span> : null}
            </p>
          )
          : (
            <div className="metric-value metric-unmeasured">
              <NullValue reason={`Not measured yet (${metric.unit})`} />
              <p className="metric-reason"><Icon name="warn" /><span><span className="visually-hidden">Reason: </span>{metric.reason}</span></p>
            </div>
          )}
        {detail ? <p className="metric-detail">{detail}</p> : null}
        <dl className="metric-facts">
          <div><dt>Direction</dt><dd><DirectionWord direction={metric.direction} /></dd></div>
          <div>
            <dt>Noise band</dt>
            <dd>{metric.status === 'measured' ? `± ${formatNumber(metric.noiseBand)} ${metric.unit}` : <NullValue reason="set at first measurement" />}</dd>
          </div>
          <div><dt>Stretch target</dt><dd>{target ?? <NullValue reason="none set in RATCHET.md" />}</dd></div>
          <div><dt>Source</dt><dd>{metric.source}</dd></div>
          <div>
            <dt>Measured at</dt>
            <dd>{metric.status === 'measured' ? <Commit commit={metric.measuredAtCommit} /> : <NullValue reason="not measured" />}</dd>
          </div>
        </dl>
      </article>
    </li>
  );
}

function Summary({ baseline, revision }: { baseline: Baseline; revision: SnapshotRevision }) {
  const measured = baseline.metrics.filter(m => m.status === 'measured').length;
  const total = baseline.metrics.length;
  const score = fitness(baseline, baseline);
  return (
    <div className="health-sum">
      <Tile id="health-fitness" icon="gauge" title="Fitness" className="health-stat">
        <p className="health-n"><b>{score.toFixed(3)}</b></p>
        <p className="sub">This snapshot is the reference, so it scores 0. Each later measurement scores the weighted sum of its normalized improvements over it, as <code>tools/ratchet</code> does.</p>
      </Tile>
      <Tile id="health-measured" icon="check" title="Measured" className="health-stat">
        <p className="health-n"><b>{measured}</b><span className="of">of {total}</span></p>
        <p className="sub">{measured} metrics count toward fitness. {total - measured} wait for a gate or a collector; each shows its reason below.</p>
      </Tile>
      <Tile id="health-snapshot" icon="disk" title="Snapshot" className="health-stat">
        <dl className="facts">
          <div>
            <dt>Commit</dt>
            <dd>
              {revision.commit ? <Commit commit={revision.commit} /> : <NullValue reason="unknown (built without Git)" />}
              {revision.dirty ? <span className="pill" data-tone="warn">with local changes</span> : null}
            </dd>
          </div>
          <div><dt>Schema</dt><dd>version {baseline.schemaVersion}</dd></div>
          <div><dt>Files</dt><dd><code>metrics/baseline.json</code><code>metrics/experiments.jsonl</code></dd></div>
        </dl>
      </Tile>
    </div>
  );
}

/** Before → after, with the scoreboard unit when the experiment's metric is on it. */
function BeforeAfter({ e, unit }: { e: Experiment; unit: string | undefined }) {
  const value = (v: number | null) => v === null ? <NullValue reason="not recorded" /> : <span>{formatNumber(v)}</span>;
  return (
    <span className="ba">
      {value(e.before)}
      <span aria-hidden="true">→</span>
      <span className="visually-hidden"> to </span>
      {value(e.after)}
      {unit ? <span className="ba-unit">{unit}</span> : null}
    </span>
  );
}

function Experiments({ experiments, baseline }: { experiments: Experiment[]; baseline: Baseline }) {
  const recent = recentExperiments(experiments, RECENT_LIMIT);
  const units = new Map(baseline.metrics.map(m => [m.id, m.unit]));
  return (
    <section className="tile table-tile health-exp" aria-labelledby="health-experiments">
      <header className="tile-head">
        <h2 id="health-experiments"><Icon name="act" />Recent experiments</h2>
        <span className="tile-aside">
          {experiments.length > recent.length ? `newest ${recent.length} of ${experiments.length}` : `${experiments.length} logged`}, newest first
        </span>
      </header>
      {recent.length === 0
        ? <Empty title="No experiments logged yet">Each ratchet iteration adds a line to <code>metrics/experiments.jsonl</code>, kept or not. They show here, newest first.</Empty>
        : (
          <div className="table-scroll" tabIndex={0} role="region" aria-label="Experiments table">
            <table className="table" aria-labelledby="health-experiments">
              <thead>
                <tr><th scope="col">Date</th><th scope="col">Lane</th><th scope="col">Idea</th><th scope="col">Metric</th><th scope="col">Before → after</th><th scope="col">Result</th><th scope="col">PR</th></tr>
              </thead>
              <tbody>
                {recent.map(e => (
                  <tr key={e.line}>
                    <td className="mono">{e.date}</td>
                    <td><span className="tag">{e.lane}</span></td>
                    <th scope="row" className="exp-idea">{e.idea}{e.notes ? <span className="exp-notes">{e.notes}</span> : null}</th>
                    <td><code>{e.metric}</code></td>
                    <td className="num"><BeforeAfter e={e} unit={units.get(e.metric)} /></td>
                    <td><StatusWord look={RESULT_STATUS[experimentResult(e)]} status={experimentResult(e)} /></td>
                    <td className="mono">{e.pr === null ? <NullValue reason="no PR" /> : `#${e.pr}`}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
    </section>
  );
}

/**
 * Health: the ratchet scoreboard (docs/RATCHET.md Phase 1), read-only, from
 * the metrics/ snapshot built into this dashboard. `snapshot` is injectable
 * for tests; the app passes nothing and gets the built one.
 */
export function HealthView({ snapshot = BUILT_SNAPSHOT }: { snapshot?: HealthSnapshot }) {
  const lede = 'The ratchet scoreboard: every Phase 1 metric, the fitness and the latest experiments.';
  if (!snapshot.ok) {
    return (
      <Page title="Health" lede={lede}>
        <div className="state state-error" role="alert">
          <p className="state-title">The scoreboard snapshot in this build is malformed.</p>
          <p>{snapshot.error}</p>
          <p>Nothing is shown rather than a wrong number. Fix <code>metrics/</code> or <code>ui/src/app/health.ts</code> and rebuild.</p>
        </div>
      </Page>
    );
  }
  const { baseline, experiments, revision } = snapshot;
  return (
    <Page title="Health" lede={lede}>
      <Summary baseline={baseline} revision={revision} />
      <div className="health-areas">
        {/* Every area, always: parseBaseline guarantees the whole catalog, so none is ever empty or dropped. */}
        {metricsByArea(baseline).map(({ area, metrics }) => {
          const measured = metrics.filter(m => m.status === 'measured').length;
          return (
            <Tile key={area} id={`health-area-${area.toLowerCase()}`} title={area} aside={`${measured} of ${metrics.length} measured`} className="health-area">
              <ul className="metrics" aria-label={`${area} metrics`}>
                {metrics.map(m => <MetricCard key={m.id} metric={m} />)}
              </ul>
            </Tile>
          );
        })}
      </div>
      <Experiments experiments={experiments} baseline={baseline} />
      <p className="foot-note">
        Read-only. Built into this dashboard from <code>metrics/</code>
        {revision.commit ? <> at commit <Commit commit={revision.commit} /></> : null}; it changes only when the dashboard is rebuilt, never live.
        Targets come from <code>docs/RATCHET.md</code>.
      </p>
    </Page>
  );
}
