// Live map: personnel positions, geofences, route tracks.
import { html, useState, useEffect, useRef, useMemo } from '../lib.js';
import { get, post, del, can, useLive, useBus, useTick, attempt, navigate, ago, fmtTime, fmtDate, coord, sentence, clock } from '../core.js';
import { Button, SimTag, RealTag, Tag, Field, Icon, Confirm, Empty, Mono } from '../ui.js';

const CENTER = [6.1432, 46.2044];
const FENCE = {
  safe: { label: 'Safe zone', color: '#86c5a4' },
  restricted: { label: 'Restricted zone', color: '#f0443a' },
  checkpoint: { label: 'Checkpoint', color: '#e0ad4a' },
};
const empty = () => ({ type: 'FeatureCollection', features: [] });

function circle(lon, lat, radiusM, props = {}) {
  const pts = [];
  const dLat = radiusM / 111320;
  const dLon = radiusM / (111320 * Math.cos((lat * Math.PI) / 180));
  for (let i = 0; i <= 72; i++) {
    const a = (i / 72) * 2 * Math.PI;
    pts.push([lon + dLon * Math.cos(a), lat + dLat * Math.sin(a)]);
  }
  return { type: 'Feature', properties: props, geometry: { type: 'Polygon', coordinates: [pts] } };
}

// Position state: live (inside an active share), delayed (share active, fixes late), last known (share over).
export function fixState(l, now = Date.now()) {
  if (!l.live) return 'last';
  const limit = Math.max(90, (l.share?.interval_sec ?? 30) * 4) * 1000;
  return now - l.ts > limit ? 'delayed' : 'live';
}
const FIX_LABEL = { live: 'Live', delayed: 'Signal delayed', last: 'Last known' };

function markerEl(onClick) {
  const el = document.createElement('div');
  el.className = 'mk';
  el.innerHTML = '<i class="mk-pulse"></i><i class="mk-hdg"></i><i class="mk-dot"></i><div class="mk-label"><b></b><span class="mk-simtag">SIM</span><small></small></div>';
  el.addEventListener('click', (e) => { e.stopPropagation(); onClick(); });
  return el;
}

export function LiveMap({ route }) {
  useTick(5000);
  const boxRef = useRef(null);
  const mapRef = useRef(null);
  const markers = useRef(new Map());
  const fenceLabels = useRef(new Map());
  const [ready, setReady] = useState(false);
  const [tileError, setTileError] = useState(false);
  const [selected, setSelected] = useState(route.query.get('focus'));
  const [hours, setHours] = useState(6);
  const [track, setTrack] = useState(null);
  const [draft, setDraft] = useState(null); // geofence being created: { name, kind, radiusM, lat, lon }
  const [removing, setRemoving] = useState(null);
  const [events, setEvents] = useState([]);
  const draftRef = useRef(null);
  draftRef.current = draft;
  const focused = useRef(null);

  const q = useLive(() => get('/map'), ['share', 'sos', 'presence', 'device']);
  const [locs, setLocs] = useState([]);
  useEffect(() => { if (q.data) setLocs(q.data.locations); }, [q.data]);
  const fences = q.data?.geofences ?? [];

  // Positions arrive one at a time on the live stream and are merged in place.
  useBus('location', (l) => {
    setLocs((cur) => {
      if (!cur.some((x) => x.pid === l.pid)) { q.reload(); return cur; }
      return cur.map((x) => (x.pid === l.pid ? { ...x, ...l, live: true } : x));
    });
    if (l.pid === selected) setTrack((t) => (t ? { ...t, points: [...t.points, { lat: l.lat, lon: l.lon, ts: l.ts, simulated: l.simulated ? 1 : 0, sos: l.sos ? 1 : 0 }] } : t));
  }, [selected]);
  useBus('geofence', (g) => setEvents((l) => [g, ...l].slice(0, 6)));

  useEffect(() => { const f = route.query.get('focus'); if (f) { setSelected(f); focused.current = null; } }, [route.query.get('focus')]);

  // ---- Map setup ----
  useEffect(() => {
    const gl = window.maplibregl;
    gl.setWorkerUrl('/vendor/maplibre-gl-csp-worker.js');
    const map = new gl.Map({
      container: boxRef.current,
      center: CENTER,
      zoom: 13.4,
      maxZoom: 19,
      attributionControl: false,
      dragRotate: false,
      pitchWithRotate: false,
      style: {
        version: 8,
        sources: { base: { type: 'raster', tiles: [`${location.origin}/tiles/{z}/{x}/{y}.png`], tileSize: 256, maxzoom: 19, attribution: '© OpenStreetMap contributors' } },
        layers: [
          { id: 'bg', type: 'background', paint: { 'background-color': '#0d1012' } },
          { id: 'base', type: 'raster', source: 'base', paint: { 'raster-fade-duration': 150, 'raster-saturation': -1, 'raster-brightness-min': 1, 'raster-brightness-max': 0.12, 'raster-contrast': 0.25 } },
        ],
      },
    });
    map.addControl(new gl.NavigationControl({ showCompass: false }), 'top-left');
    map.addControl(new gl.ScaleControl({ unit: 'metric' }), 'bottom-left');
    map.addControl(new gl.AttributionControl({ compact: false, customAttribution: '© OpenStreetMap contributors' }), 'bottom-right');
    map.touchZoomRotate.disableRotation();
    map.on('error', (e) => { if (e?.sourceId === 'base' || e?.error?.status === 404) setTileError(true); });
    map.on('load', () => {
      for (const id of ['fences', 'draft', 'track']) map.addSource(id, { type: 'geojson', data: empty() });
      const color = ['match', ['get', 'kind'], 'safe', FENCE.safe.color, 'restricted', FENCE.restricted.color, FENCE.checkpoint.color];
      map.addLayer({ id: 'fence-fill', type: 'fill', source: 'fences', paint: { 'fill-color': color, 'fill-opacity': ['match', ['get', 'kind'], 'restricted', 0.13, 0.07] } });
      map.addLayer({ id: 'fence-line', type: 'line', source: 'fences', filter: ['!=', ['get', 'kind'], 'restricted'], paint: { 'line-color': color, 'line-width': 1.5, 'line-opacity': 0.9 } });
      map.addLayer({ id: 'fence-line-restricted', type: 'line', source: 'fences', filter: ['==', ['get', 'kind'], 'restricted'], paint: { 'line-color': color, 'line-width': 1.8, 'line-dasharray': [3, 2] } });
      map.addLayer({ id: 'draft-fill', type: 'fill', source: 'draft', paint: { 'fill-color': color, 'fill-opacity': 0.16 } });
      map.addLayer({ id: 'draft-line', type: 'line', source: 'draft', paint: { 'line-color': '#ffffff', 'line-width': 1.5, 'line-dasharray': [2, 2] } });
      map.addLayer({ id: 'track-real', type: 'line', source: 'track', filter: ['!', ['get', 'sim']], layout: { 'line-cap': 'round', 'line-join': 'round' }, paint: { 'line-color': '#86c5a4', 'line-width': 2.5, 'line-opacity': 0.9 } });
      map.addLayer({ id: 'track-sim', type: 'line', source: 'track', filter: ['get', 'sim'], paint: { 'line-color': '#8fa6e8', 'line-width': 2, 'line-dasharray': [2, 2] } });
      setReady(true);
    });
    map.on('click', (e) => {
      if (draftRef.current) setDraft({ ...draftRef.current, lat: e.lngLat.lat, lon: e.lngLat.lng });
      else setSelected(null);
    });
    mapRef.current = map;
    const ro = new ResizeObserver(() => map.resize());
    ro.observe(boxRef.current);
    return () => { ro.disconnect(); map.remove(); mapRef.current = null; markers.current.clear(); fenceLabels.current.clear(); };
  }, []);

  // ---- Markers ----
  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;
    const seen = new Set();
    const now = Date.now();
    for (const l of locs) {
      seen.add(l.pid);
      let m = markers.current.get(l.pid);
      if (!m) {
        m = new window.maplibregl.Marker({ element: markerEl(() => { if (!draftRef.current) setSelected(l.pid); }), anchor: 'center' }).setLngLat([l.lon, l.lat]).addTo(map);
        markers.current.set(l.pid, m);
      }
      m.setLngLat([l.lon, l.lat]);
      const el = m.getElement();
      const st = fixState(l, now);
      el.className = `maplibregl-marker maplibregl-marker-anchor-center mk mk-${l.simulated ? 'sim' : 'real'} mk-${st}${l.sos ? ' mk-sos' : ''}${l.pid === selected ? ' mk-selected' : ''}${l.hdg == null ? ' mk-nohdg' : ''}`;
      el.style.zIndex = l.sos ? 5 : l.pid === selected ? 4 : st === 'live' ? 3 : 1;
      el.querySelector('.mk-hdg').style.transform = `rotate(${l.hdg ?? 0}deg)`;
      el.querySelector('b').textContent = l.callsign;
      el.querySelector('small').textContent = l.sos ? 'SOS' : st === 'live' ? '' : `${FIX_LABEL[st]}, ${ago(l.ts, now)}`;
      el.title = `${l.callsign}, ${l.name}${l.simulated ? ' (simulated)' : ''}`;
    }
    for (const [pid, m] of markers.current) if (!seen.has(pid)) { m.remove(); markers.current.delete(pid); }
  });

  // ---- Geofences ----
  useEffect(() => {
    const map = mapRef.current;
    if (!map || !ready) return;
    map.getSource('fences').setData({ type: 'FeatureCollection', features: fences.map((g) => circle(g.lon, g.lat, g.radius_m, { kind: g.kind })) });
    const seen = new Set();
    for (const g of fences) {
      seen.add(g.id);
      let m = fenceLabels.current.get(g.id);
      if (!m) {
        const el = document.createElement('div');
        m = new window.maplibregl.Marker({ element: el, anchor: 'bottom' }).setLngLat([g.lon, g.lat]).addTo(map);
        fenceLabels.current.set(g.id, m);
      }
      m.getElement().className = `maplibregl-marker maplibregl-marker-anchor-bottom fence-label fence-${g.kind}`;
      m.getElement().textContent = g.name;
      m.setLngLat([g.lon, g.lat + g.radius_m / 111320]);
    }
    for (const [id, m] of fenceLabels.current) if (!seen.has(id)) { m.remove(); fenceLabels.current.delete(id); }
  }, [ready, fences]);

  // ---- Draft geofence ----
  useEffect(() => {
    const map = mapRef.current;
    if (!map || !ready) return;
    map.getCanvas().style.cursor = draft ? 'crosshair' : '';
    map.getSource('draft').setData(draft?.lat != null ? { type: 'FeatureCollection', features: [circle(draft.lon, draft.lat, Number(draft.radiusM) || 10, { kind: draft.kind })] } : empty());
  }, [ready, draft]);

  // ---- Selected person: track and focus ----
  const person = locs.find((l) => l.pid === selected) ?? null;
  useEffect(() => {
    setTrack(null);
    if (!selected) return;
    let live = true;
    get(`/track/${selected}?hours=${hours}`).then((t) => { if (live) setTrack(t); }, () => { if (live) setTrack({ points: [], failed: true }); });
    return () => { live = false; };
  }, [selected, hours]);
  useEffect(() => {
    const map = mapRef.current;
    if (!map || !ready) return;
    const feats = [];
    let seg = null;
    for (const p of track?.points ?? []) {
      const sim = !!p.simulated;
      if (!seg || seg.properties.sim !== sim) {
        const prev = seg?.geometry.coordinates.at(-1);
        seg = { type: 'Feature', properties: { sim }, geometry: { type: 'LineString', coordinates: prev ? [prev] : [] } };
        feats.push(seg);
      }
      seg.geometry.coordinates.push([p.lon, p.lat]);
    }
    map.getSource('track').setData({ type: 'FeatureCollection', features: feats.filter((f) => f.geometry.coordinates.length > 1) });
  }, [ready, track]);
  useEffect(() => {
    if (!ready || !person || focused.current === person.pid) return;
    focused.current = person.pid;
    mapRef.current.easeTo({ center: [person.lon, person.lat], zoom: Math.max(mapRef.current.getZoom(), 14.5), duration: 600 });
  }, [ready, person?.pid]);
  useEffect(() => { if (!selected) focused.current = null; }, [selected]);

  const fitAll = () => {
    const pts = [...locs.map((l) => [l.lon, l.lat]), ...fences.map((g) => [g.lon, g.lat])];
    if (pts.length === 0) return mapRef.current.easeTo({ center: CENTER, zoom: 13.4 });
    const b = new window.maplibregl.LngLatBounds(pts[0], pts[0]);
    pts.forEach((p) => b.extend(p));
    mapRef.current.fitBounds(b, { padding: 90, maxZoom: 15.5, duration: 600 });
  };

  const saveFence = async () => {
    const ok = await attempt(() => post('/geofences', { name: draft.name.trim(), kind: draft.kind, radiusM: Number(draft.radiusM), lat: draft.lat, lon: draft.lon }), 'Geofence created');
    if (ok) { setDraft(null); q.reload(); }
  };
  const draftValid = draft && draft.name.trim() && draft.lat != null && Number(draft.radiusM) >= 10 && Number(draft.radiusM) <= 100000;
  const now = Date.now();
  const sorted = useMemo(() => [...locs].sort((a, b) => (b.sos - a.sos) || a.callsign.localeCompare(b.callsign)), [locs]);
  const hasSim = locs.some((l) => l.simulated);
  const allowFence = can('geofences');

  return html`<div class="mapview">
    <div class="map-wrap">
      <div class="map" ref=${boxRef}></div>
      <div class="map-tools">
        <${Button} small icon="locate" onClick=${fitAll}>Fit all<//>
        <${Button} small icon="plus" disabled=${!allowFence || !!draft} title=${allowFence ? '' : 'Your role cannot manage geofences'}
          onClick=${() => { setSelected(null); setDraft({ name: '', kind: 'safe', radiusM: 200, lat: null, lon: null }); }}>Add geofence<//>
      </div>
      <div class="map-legend">
        <span><i class="lg lg-real"></i>Real device</span>
        <span><i class="lg lg-sim"></i>Simulated <${SimTag} /></span>
        <span><i class="lg lg-last"></i>Last known</span>
        <span><i class="lg lg-sos"></i>SOS</span>
        <span><i class="lg lg-zone" style="--c:${FENCE.safe.color}"></i>Safe</span>
        <span><i class="lg lg-zone lg-dash" style="--c:${FENCE.restricted.color}"></i>Restricted</span>
        <span><i class="lg lg-zone" style="--c:${FENCE.checkpoint.color}"></i>Checkpoint</span>
      </div>
      ${draft && draft.lat == null && html`<div class="map-hint">Click the map to place the centre of the geofence</div>`}
      ${tileError && html`<div class="map-hint map-hint-warn">Some map tiles are not cached on the relay and could not be fetched. Positions and geofences are still accurate.</div>`}
    </div>

    <aside class="map-side">
      ${draft ? html`
        <header class="side-head"><h2>New geofence</h2><button type="button" class="icon-btn" aria-label="Cancel" onClick=${() => setDraft(null)}><${Icon} name="close" /></button></header>
        <div class="side-body form">
          <${Field} label="Name"><input maxlength="60" value=${draft.name} onInput=${(e) => setDraft({ ...draft, name: e.target.value })} placeholder="For example: Staging area" /><//>
          <${Field} label="Kind" hint=${draft.kind === 'restricted' ? 'Entering raises an incident.' : draft.kind === 'safe' ? 'Leaving raises an incident.' : 'Entries and exits are logged.'}>
            <select value=${draft.kind} onChange=${(e) => setDraft({ ...draft, kind: e.target.value })}>
              ${Object.entries(FENCE).map(([k, v]) => html`<option value=${k}>${v.label}</option>`)}
            </select>
          <//>
          <${Field} label="Radius, metres" hint="10 to 100000.">
            <div class="range-row">
              <input type="range" min="20" max="1500" step="10" value=${Math.min(1500, Number(draft.radiusM) || 20)} onInput=${(e) => setDraft({ ...draft, radiusM: Number(e.target.value) })} />
              <input type="number" min="10" max="100000" value=${draft.radiusM} onInput=${(e) => setDraft({ ...draft, radiusM: e.target.value })} />
            </div>
          <//>
          <dl class="kv"><div><dt>Centre</dt><dd class="mono">${draft.lat == null ? 'Click the map' : coord(draft.lat, draft.lon)}</dd></div></dl>
          <div class="btn-row"><${Button} onClick=${() => setDraft(null)}>Cancel<//><${Button} kind="primary" disabled=${!draftValid} onClick=${saveFence}>Create geofence<//></div>
        </div>`
      : person ? html`
        <header class="side-head">
          <div><h2>${person.callsign} ${person.simulated ? html`<${SimTag} />` : html`<${RealTag} />`}</h2><p>${person.name}, ${sentence(person.role)}</p></div>
          <button type="button" class="icon-btn" aria-label="Close" onClick=${() => setSelected(null)}><${Icon} name="close" /></button>
        </header>
        <div class="side-body">
          ${person.sos && html`<div class="side-sos"><${Icon} name="sos" size=${16} />Emergency share is active. Position updates every few seconds.</div>`}
          ${person.simulated && html`<p class="side-note">This position is generated by the simulator. It is not a real person.</p>`}
          <dl class="kv">
            <div><dt>Position state</dt><dd><${Tag} tone=${{ live: 'ok', delayed: 'warn', last: 'neutral' }[fixState(person, now)]}>${FIX_LABEL[fixState(person, now)]}<//></dd></div>
            <div><dt>Last fix</dt><dd>${fmtTime(person.ts)} <span class="muted">(${ago(person.ts, now)})</span></dd></div>
            <div><dt>Coordinates</dt><dd class="mono">${coord(person.lat, person.lon)}</dd></div>
            <div><dt>Accuracy</dt><dd>${person.acc == null ? 'Not reported' : `${Math.round(person.acc)} m`}</dd></div>
            <div><dt>Speed</dt><dd>${person.spd == null ? 'Not reported' : `${(person.spd * 3.6).toFixed(1)} km/h`}</dd></div>
            <div><dt>Heading</dt><dd>${person.hdg == null ? 'Not reported' : `${Math.round(person.hdg)}°`}</dd></div>
            <div><dt>Sharing</dt><dd>${person.share ? `${sentence(person.share.reason)}, every ${person.share.interval_sec} s, ${clock(person.share.expires_at - now)} left` : 'Not sharing. Showing the last shared position.'}</dd></div>
            <div><dt>Duty</dt><dd>${person.checked_in ? 'Checked in' : 'Not checked in'}, ${person.availability}</dd></div>
            <div><dt>Personnel ID</dt><dd class="mono">${person.pid}</dd></div>
          </dl>
          <div class="side-sub">
            <h3>Route track</h3>
            <select value=${hours} onChange=${(e) => setHours(Number(e.target.value))} aria-label="Track period">
              <option value="1">Last hour</option><option value="6">Last 6 hours</option><option value="24">Last 24 hours</option><option value="72">Last 72 hours</option>
            </select>
          </div>
          <p class="side-note">${!track ? 'Loading track.' : track.failed ? 'The track could not be loaded.' : track.points.length === 0 ? 'No positions were shared in this period.'
            : `${track.points.length} positions, from ${fmtDate(track.points[0].ts)} to ${fmtTime(track.points.at(-1).ts)}. ${track.points.some((p) => p.simulated) ? 'Dashed line: simulated.' : 'Solid line: real device.'}`}</p>
          <div class="btn-row"><${Button} small icon="people" onClick=${() => navigate('/personnel')}>Open directory<//></div>
        </div>`
      : html`
        <header class="side-head"><div><h2>Positions</h2><p>${locs.length} located, ${locs.filter((l) => l.live).length} sharing now</p></div></header>
        <div class="side-body side-scroll">
          ${selected && !q.loading && html`<p class="side-note">No shared position is on record for ${selected}.</p>`}
          ${locs.length === 0 ? html`<${Empty} title="Nobody is sharing a position">Personnel choose when to share their location, and each share is time-boxed.<//>` : html`
            <ul class="plist">
              ${sorted.map((l) => {
                const st = fixState(l, now);
                return html`<li key=${l.pid}><button type="button" onClick=${() => setSelected(l.pid)}>
                  <i class=${`pdot pdot-${l.sos ? 'sos' : st} pdot-${l.simulated ? 'sim' : 'real'}`}></i>
                  <span class="plist-main"><b>${l.callsign}</b> ${l.simulated && html`<${SimTag} />`}<small>${l.name}</small></span>
                  <span class="plist-state">${l.sos ? html`<${Tag} tone="alert">SOS<//>` : st === 'live' ? 'Live' : FIX_LABEL[st]}<small>${ago(l.ts, now)}</small></span>
                </button></li>`;
              })}
            </ul>`}
          ${hasSim && html`<p class="side-note">Entries tagged SIM are simulator output. Untagged entries come from real enrolled devices.</p>`}

          <div class="side-sub"><h3>Geofences</h3><span class="muted">${fences.length}</span></div>
          ${fences.length === 0 ? html`<p class="side-note">No geofences. Use Add geofence, then click the map.</p>` : html`
            <ul class="flist">
              ${fences.map((g) => html`<li key=${g.id}>
                <i class="fswatch" style="--c:${FENCE[g.kind]?.color}"></i>
                <button type="button" class="flist-main" onClick=${() => mapRef.current.easeTo({ center: [g.lon, g.lat], zoom: 15 })}><b>${g.name}</b><small>${FENCE[g.kind]?.label ?? g.kind}, ${Math.round(g.radius_m)} m radius</small></button>
                <button type="button" class="icon-btn" aria-label=${`Delete ${g.name}`} title=${allowFence ? 'Delete geofence' : 'Your role cannot manage geofences'} disabled=${!allowFence} onClick=${() => setRemoving(g)}><${Icon} name="trash" size=${16} /></button>
              </li>`)}
            </ul>`}

          ${events.length > 0 && html`
            <div class="side-sub"><h3>Geofence events</h3></div>
            <ul class="elist">
              ${events.map((e) => html`<li key=${e.ts + e.pid + e.geofenceId}><span class="mono muted">${fmtTime(e.ts)}</span> <b>${e.callsign}</b> ${e.transition} ${e.name} ${e.simulated && html`<${SimTag} />`}</li>`)}
            </ul>`}
        </div>`}
    </aside>

    ${removing && html`<${Confirm} title="Delete geofence" danger confirmLabel="Delete geofence" onClose=${() => setRemoving(null)}
      body=${html`<p>Delete <b>${removing.name}</b>? Entries and exits will no longer be evaluated. The deletion is audited.</p>`}
      onConfirm=${() => attempt(async () => { await del(`/geofences/${removing.id}`); q.reload(); }, 'Geofence deleted')} />`}
  </div>`;
}

void Mono;
