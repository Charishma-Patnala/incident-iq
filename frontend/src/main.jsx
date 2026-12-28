import React, { useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { api, hasSession, logout, setTokens } from './api';
import './style.css';
import { Collectors, AlertGroups } from './Telemetry';
import { Notifications } from './Notifications';

const levels = ['critical', 'high', 'medium', 'low'];
const states = ['open', 'investigating', 'resolved'];
const readable = value => value.replaceAll('_', ' ').replace(/^./, x => x.toUpperCase());
const date = value => new Date(value).toLocaleString();
function Badge({ value }) { return <span className={'badge ' + value}>{readable(value)}</span>; }
function Input({ label, ...props }) { return <label>{label}<input {...props} /></label>; }
function Select({ label, children, ...props }) { return <label>{label}<select {...props}>{children}</select></label>; }
function Area({ label, ...props }) { return <label>{label}<textarea {...props} /></label>; }
function Form({ title, children, onSubmit, label = 'Save', busy = false }) {
  return <form className="panel form" onSubmit={onSubmit}><h2>{title}</h2>{children}<button disabled={busy} type="submit">{busy ? 'Working…' : label}</button></form>;
}
function values(event) { return Object.fromEntries(new FormData(event.currentTarget)); }

function Login({ onLogin }) {
  const [register, setRegister] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  async function submit(event) {
    event.preventDefault();
    const data = values(event);
    setBusy(true); setError('');
    try {
      const result = await api(register ? '/auth/register' : '/auth/login', { method: 'POST', body: data, authenticate: false });
      setTokens(result.tokens); onLogin(result.user);
    } catch (e) { setError(e.message); } finally { setBusy(false); }
  }
  return <div className="login-shell"><div className="login-brand"><div className="logo">IQ</div><h1>IncidentIQ</h1><p>Respond to incidents with clarity.</p><div className="login-art"><div className="orb"/><div className="signal"><span/><span/><span/><span/><span/><span/><span/></div></div><p className="muted">Operations · Incident response · Team collaboration</p></div><section className="login-main"><Form title={register ? 'Create your account' : 'Sign in to your workspace'} onSubmit={submit} label={register ? 'Create account' : 'Sign in'} busy={busy}>
    {register && <Input label="Full name" name="full_name" required maxLength={150} autoComplete="name"/>}
    <Input label="Email" name="email" type="email" required autoComplete="email"/>
    <Input label={register ? 'Password (15+ characters)' : 'Password'} name="password" type="password" minLength={register ? 15 : undefined} maxLength={128} required autoComplete={register ? 'new-password' : 'current-password'}/>
    {error && <p className="error" role="alert">{error}</p>}
    <button className="secondary" type="button" onClick={() => {setRegister(!register);setError('');}}>{register ? 'Already have an account? Sign in' : 'Create a new account'}</button>
  </Form></section></div>;
}

const metricLabels = {latency_ms:'Latency (ms)', error_rate_percent:'Error rate (%)', cpu_percent:'CPU utilization (%)'};
function Monitoring({ base, services, canCreate, onError, onPromote, onOpen }) {
  const [service, setService] = useState(services[0]?.id || '');
  const [metric, setMetric] = useState('latency_ms');
  const [rows, setRows] = useState([]);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [updated, setUpdated] = useState(null);
  const request = useRef(0);
  const path = base + '/services/' + service + '/metrics';
  async function load() {
    const key = ++request.current;
    if (!service) {setRows([]);return;}
    setLoading(true);setError('');
    try {
      const data = await api(path + '?metric=' + metric);
      if (key === request.current) {setRows(data);setUpdated(new Date());}
    } catch(e) { if (key === request.current) {setError(e.message);onError(e);} }
    finally {if (key === request.current) setLoading(false);}
  }
  useEffect(() => {setRows([]);setUpdated(null);}, [service,metric]);
  useEffect(() => {
    let active=true,timer;
    async function poll() {
      if (document.visibilityState==='visible' && !busy) await load();
      if(active) timer=setTimeout(poll,5000);
    }
    poll();
    return () => {active=false;clearTimeout(timer);request.current++;};
  }, [service,metric,busy]);
  async function submit(e) {
    e.preventDefault();const form=e.currentTarget;const data=values(e);
    setBusy(true);setError('');
    try {await api(path,{method:'POST',body:{metric,value:Number(data.value)}});form.reset();await load();}
    catch(e){setError(e.message);onError(e);}finally{setBusy(false);}
  }
  async function promote(row) {
    setBusy(true);setError('');
    try {const incident=await api(base+'/metrics/'+row.id+'/incident',{method:'POST'});await load();await onPromote(incident);}
    catch(e){setError(e.message);onError(e);}finally{setBusy(false);}
  }
  const recent = rows.slice(0,20).reverse();
  const maxValue = Math.max(1, ...recent.map(r => Math.max(r.value,r.threshold || 0)));
  return <><section className="panel">
    <div className="section-head"><h2>Service metric monitoring</h2><small className="live-state" role="status">{error?'Refresh interrupted':updated?'Live · updated '+updated.toLocaleTimeString():'Connecting…'}</small></div><p className="muted">Submit or inspect numerical observations. Statistical detection uses at least five previous non-anomalous samples. Separate ML review requires at least 30 prior samples and a running worker.</p>
    <div className="filters monitoring-filters"><Select label="Service" value={service} disabled={busy} onChange={e=>{request.current++;setService(e.target.value);}}><option value="">Select a service</option>{services.map(s=><option key={s.id} value={s.id}>{s.name}</option>)}</Select><Select label="Metric" value={metric} disabled={busy} onChange={e=>{request.current++;setMetric(e.target.value);}}>{Object.entries(metricLabels).map(([key,label])=><option key={key} value={key}>{label}</option>)}</Select></div>
    {error && <p className="error" role="alert">{error}</p>}
    {loading && <p className="muted">Loading samples…</p>}
    {recent.length > 0 && <div className="metric-chart" aria-label="Last 20 metric samples">{recent.map(r=><div className="sample" key={r.id} title={date(r.created_at)+': '+r.value}><span className={r.is_anomaly?'anomaly':''} style={{height:Math.max(2,100*r.value/maxValue)+'%'}}/><small>{Number(r.value.toFixed(1))}</small></div>)}</div>}
    <div className="table-wrap"><table><thead><tr><th>Observed</th><th>Value</th><th>Baseline threshold</th><th>Result</th><th>ML review</th><th>Action</th></tr></thead><tbody>{rows.map(r=><tr key={r.id}><td>{date(r.created_at)}</td><td>{r.value.toFixed(2)}</td><td>{r.threshold === null ? r.baseline_count+'/5 samples' : r.threshold.toFixed(2)}</td><td><Badge value={r.is_anomaly?'critical':r.threshold===null?'learning':'normal'}/></td><td><Badge value={r.ml_state==='outlier'?'high':r.ml_state==='not_queued'?'not scored':r.ml_state}/>{r.ml_state==='outlier'&&<small>Unusual pattern</small>}{r.ml_history_count!=null&&<small>{r.ml_history_count} prior samples</small>}</td><td>{r.incident_id ? <button className="text-button" onClick={()=>onOpen(r.incident_id)}>View incident</button>  : r.is_anomaly && canCreate ? <button disabled={busy} onClick={()=>promote(r)}>Create incident</button> : '—'}</td></tr>)}</tbody></table>{!rows.length && <p className="empty">No metric observations yet.</p>}</div>
    </section>{canCreate && service && <Form title="Record metric observation" busy={busy} label="Record sample" onSubmit={submit}><Input label={metricLabels[metric]} name="value" type="number" step="any" min="0" max={metric==='latency_ms'?100000000:100} required/></Form>}</>;
}
function Dashboard({ user, onLogout }) {
  const [orgs, setOrgs] = useState([]);
  const [org, setOrg] = useState('');
  const [page, setPage] = useState('Overview');
  const [summary, setSummary] = useState(null);
  const [services, setServices] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [members, setMembers] = useState([]);
  const [selected, setSelected] = useState(null);
  const [events, setEvents] = useState([]);
  const [advice, setAdvice] = useState(null);
  const [statusFilter, setStatusFilter] = useState('');
  const [search, setSearch] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [liveUpdated, setLiveUpdated] = useState(null);
  const detailRequest = useRef(0);
  const activeOrg = useRef(org);
  activeOrg.current = org;
  const workspace = orgs.find(o => o.id === org);
  const role = workspace?.role;
  const canCreate = ['engineer', 'manager', 'admin'].includes(role);
  const canAssign = ['manager', 'admin'].includes(role);
  const admin = role === 'admin';
  const base = '/organizations/' + org;
  function failed(e) { if (!hasSession()) onLogout(); else setError(e.message); }
  async function loadOrgs() {
    const list = await api('/organizations');
    setOrgs(list);
    return list;
  }
  useEffect(() => {
    let active = true;
    api('/organizations').then(list => { if(active) { setOrgs(list); setOrg(list[0]?.id || ''); setLoading(false); }}).catch(e => { if(active) {failed(e);setLoading(false);} });
    return () => { active = false; };
  }, []);
  async function getWorkspace(id, permission) {
    const path = '/organizations/' + id;
    return Promise.all([api(path + '/summary'), api(path + '/services'), api(path + '/incidents'),
      ['manager','admin'].includes(permission) ? api(path + '/members') : Promise.resolve([])]);
  }
  function applyWorkspace([counts, serviceList, incidentList, memberList]) {
    setSummary(counts); setServices(serviceList); setIncidents(incidentList); setMembers(memberList);
  }
  useEffect(() => {
    let active = true;
    detailRequest.current++;
    setSelected(null); setEvents([]); setAdvice(null); setSummary(null); setServices([]);setIncidents([]);setMembers([]);setError('');
    if (!org || !role) return;
    setLoading(true);
    getWorkspace(org, role).then(result => { if(active) applyWorkspace(result); }).catch(e => {if(active) failed(e);}).finally(() => {if(active)setLoading(false);});
    return () => { active = false; };
  }, [org, role]);
  useEffect(()=>{
    if(!org || !role || busy || loading || selected || !['Overview','Incidents'].includes(page)) return;
    let active=true,timer;
    async function poll(){
      if(document.visibilityState==='visible'){
        try{
          const [counts,items]=await Promise.all([api(base+'/summary'),api(base+'/incidents')]);
          if(active && activeOrg.current===org){setSummary(counts);setIncidents(items);setLiveUpdated(new Date());}
        }catch(e){if(active){setLiveUpdated(null);failed(e);}}
      }
      if(active) timer=setTimeout(poll,5000);
    }
    setLiveUpdated(null);
    poll();
    return ()=>{active=false;clearTimeout(timer);};
  },[org,role,page,busy,loading,selected]);
  async function openLinkedIncident(id) {
    try{
      const item=await api(base+'/incidents/'+id);
      if(activeOrg.current===org) await openIncident(item);
    }catch(e){failed(e);}
  }
  async function openIncident(item) {
    const request = ++detailRequest.current;
    setSelected(item);setEvents([]);setAdvice(null);setPage('Incidents');
    const path = base + '/incidents/' + item.id;
    try {
      const [latest, timeline, recommendations] = await Promise.all([api(path), api(path + '/timeline'), api(path + '/advice')]);
      if (request === detailRequest.current) {setSelected(latest);setEvents(timeline);setAdvice(recommendations);}
    } catch(e) {if (request === detailRequest.current) failed(e);}
  }
  async function run(action, reload = true) {
    setBusy(true);setError('');
    try { await action(); if(reload && org) applyWorkspace(await getWorkspace(org,role)); }
    catch(e) {failed(e);} finally {setBusy(false);}
  }
  function submit(event, action, reload = true) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = values(event);
    run(async () => { await action(data); form.reset(); }, reload);
  }
  const list = incidents.filter(i => (!statusFilter || i.status === statusFilter) && (i.title + ' ' + i.description).toLowerCase().includes(search.toLowerCase()));
  const name = id => services.find(s => s.id === id)?.name || 'Service';
  const memberName = id => !id ? 'IncidentIQ automation' : members.find(m => m.user_id === id)?.full_name || (id === user.id ? user.full_name : 'Team member');

  const incidentTable = (items) => <div className="table-wrap"><table><thead><tr><th>Incident</th><th>Service</th><th>Severity</th><th>Status</th><th>Reported</th></tr></thead><tbody>{items.map(i => <tr key={i.id}><td><button className="text-button" onClick={() => openIncident(i)}>{i.title}</button><small>{i.id.slice(0,8)}{i.automation_metric?' · Automated':''}</small></td><td>{name(i.service_id)}</td><td><Badge value={i.severity}/></td><td><Badge value={i.status}/></td><td>{date(i.created_at)}</td></tr>)}</tbody></table>{!items.length && <div className="empty">No incidents to display.</div>}</div>;
  const switchPage = p => {detailRequest.current++;setPage(p);setSelected(null);setError('');};
  const changeIncident = (suffix, body, method='PATCH') => run(async () => {
    const changed = await api(base + '/incidents/' + selected.id + '/' + suffix, {method,body});
    await openIncident(changed);
  });
  return <div className="shell"><aside><div className="brand"><div className="logo">IQ</div><span>IncidentIQ</span></div><div className="workspace"><small>WORKSPACE</small><select aria-label="Workspace" value={org} disabled={busy} onChange={e => {detailRequest.current++;activeOrg.current=e.target.value;setSelected(null);setSummary(null);setServices([]);setIncidents([]);setMembers([]);setLoading(true);setOrg(e.target.value);setPage('Overview');}}><option value="">Select workspace</option>{orgs.map(o => <option key={o.id} value={o.id}>{o.name}</option>)}</select></div><nav>{['Overview','Incidents','Services','Monitoring','Alerts','Notifications',...(admin ? ['Collectors'] : []),...(canAssign ? ['Team'] : []),'Workspaces'].map(p => <button key={p} onClick={() => switchPage(p)} className={page === p ? 'active' : ''} disabled={busy}>{({Overview:'◈',Incidents:'⚑',Services:'▤',Monitoring:'⌁',Alerts:'⚠',Notifications:'♢',Collectors:'⊕',Team:'♙',Workspaces:'▦'})[p]}<span>{p}</span></button>)}</nav><div className="account"><div className="avatar">{user.full_name.slice(0,1).toUpperCase()}</div><div><strong>{user.full_name}</strong><small>{role || 'No workspace'}</small></div><button className="text-button" onClick={() => { logout();onLogout(); }} aria-label="Sign out">↪</button></div></aside>
  <main><header><div><small className="eyebrow">INCIDENT RESPONSE</small><h1>{page}</h1><p className="muted">{workspace?.name || 'Create a workspace to get started'}</p></div><div className="header-actions"><span className="connection">{summary && <><i/> {liveUpdated && !selected && ['Overview','Incidents'].includes(page) ? 'Live · '+liveUpdated.toLocaleTimeString() : 'Workspace online'}</>}</span>{org && <button className="secondary" disabled={busy || loading} onClick={() => run(async()=>{})}>Refresh</button>}</div></header>
  {error && <div className="error" role="alert">{error}</div>}{loading && <p className="muted" role="status">Loading workspace…</p>}
  {(!org || page === 'Workspaces') && <Form title="Create workspace" busy={busy} label="Create workspace" onSubmit={e => submit(e,async body => {const created = await api('/organizations',{method:'POST',body});await loadOrgs();setOrg(created.id);setPage('Overview');},false)}><Input label="Workspace name" name="name" required maxLength={150}/><Input label="Workspace slug (lowercase words and hyphens)" name="slug" required pattern="[a-z0-9]+(-[a-z0-9]+)*" maxLength={100}/></Form>}
  {org && page === 'Overview' && summary && <><div className="metrics">{[['Open',summary.open],['Investigating',summary.investigating],['Resolved',summary.resolved],['Critical active',summary.critical]].map(([label,n],i)=><div className="metric panel" key={label}><span className={'metric-dot dot'+i}/><span>{label}</span><strong>{n}</strong><small>{i === 3 ? 'Needs attention' : 'Incidents'}</small></div>)}</div><section className="panel"><div className="section-head"><div><h2>Recent incidents</h2><small>{summary.services} registered services</small></div><button className="secondary" onClick={()=>switchPage('Incidents')}>View incidents</button></div>{incidentTable(incidents.slice(0,8))}</section></>}
  {org && page === 'Services' && <div className="columns"><section className="panel"><h2>Registered services</h2>{services.length ? services.map(s => <div className="service" key={s.id}><div className="service-icon">▤</div><div><strong>{s.name}</strong><p>{s.description || 'No description'}</p></div></div>) : <p className="empty">No services registered yet.</p>}</section>{admin && <Form title="Register service" busy={busy} label="Add service" onSubmit={e=>submit(e,body=>api(base+'/services',{method:'POST',body}))}><Input label="Service name" name="name" required maxLength={120}/><Area label="Description" name="description" maxLength={2000}/></Form>}</div>}
  {org && page === 'Incidents' && !selected && <><section className="panel"><div className="section-head"><h2>Incidents</h2><div className="filters"><input aria-label="Search incidents" placeholder="Search incidents" value={search} onChange={e=>setSearch(e.target.value)}/><select aria-label="Filter status" value={statusFilter} onChange={e=>setStatusFilter(e.target.value)}><option value="">All statuses</option>{states.map(s=><option key={s} value={s}>{readable(s)}</option>)}</select></div></div>{incidentTable(list)}<small className="footnote">Showing up to 100 most recent incidents.</small></section>{canCreate && <Form title="Report incident" label="Create incident" busy={busy || !services.length} onSubmit={e=>submit(e,body=>api(base+'/incidents',{method:'POST',body}))}><Input label="Incident title" name="title" required maxLength={200}/><Select label="Affected service" name="service_id" required><option value="">Choose a service</option>{services.map(s=><option key={s.id} value={s.id}>{s.name}</option>)}</Select>{!services.length && <p className="muted">Register a service before reporting an incident.</p>}<Select label="Severity" name="severity" defaultValue="medium">{levels.map(s=><option key={s} value={s}>{readable(s)}</option>)}</Select><Area label="Description and impact" name="description" required maxLength={8000}/></Form>}</>}
  {org && page === 'Incidents' && selected && <><button className="secondary back" onClick={()=>{detailRequest.current++;setSelected(null);}}>← All incidents</button><section className="panel detail"><div className="section-head"><h2>{selected.title}</h2><Badge value={selected.status}/></div><p>{selected.description}</p><div className="metadata"><span><Badge value={selected.severity}/></span><span>{name(selected.service_id)}</span><span>Assigned: {selected.assignee_id ? memberName(selected.assignee_id) : 'Unassigned'}</span></div>{canCreate && <div className="actions">{(selected.status === 'open' ? ['investigating','resolved'] : selected.status === 'investigating' ? ['resolved'] : ['open']).map(s=><button key={s} disabled={busy} onClick={()=>changeIncident('status',{status:s})}>{s==='open'?'Reopen':s==='resolved'?'Resolve':'Investigate'}</button>)}<select aria-label="Change severity" value={selected.severity} disabled={busy} onChange={e=>changeIncident('severity',{severity:e.target.value})}>{levels.map(s=><option key={s} value={s}>{readable(s)}</option>)}</select>{canAssign && <select aria-label="Assignee" value={selected.assignee_id || ''} disabled={busy} onChange={e=>changeIncident('assignment',{assignee_id:e.target.value || null})}><option value="">Unassigned</option>{members.filter(m=>m.is_active).map(m=><option key={m.id} value={m.user_id}>{m.full_name}</option>)}</select>}</div>}</section><div className="columns"><section className="panel"><h2>Timeline</h2>{events.map(e=><div className="event" key={e.id}><div/><article><strong>{readable(e.action)}</strong><p>{e.detail}</p><small>{date(e.created_at)} · {memberName(e.actor_id)}</small></article></div>)}{canCreate && <form onSubmit={e=>{e.preventDefault();const data=values(e);e.currentTarget.reset();changeIncident('notes',data,'POST');}}><Area name="detail" label="Add investigation note" required maxLength={2000}/><button disabled={busy}>Add note</button></form>}</section>{advice && <section className="panel advice"><h2>Triage suggestions</h2><Badge value={advice.suggested_severity}/><h3>{advice.category}</h3><ol>{advice.recommendations.map(r=><li key={r}>{r}</li>)}</ol><p className="muted">Rule-based guidance. Verify suggestions with actual service evidence.</p></section>}</div></>}
  {org && page === 'Monitoring' && !loading && <Monitoring key={org} base={base} services={services} canCreate={canCreate} onError={failed} onOpen={openLinkedIncident} onPromote={async item=>{const data=await getWorkspace(org,role);if(activeOrg.current===org){applyWorkspace(data);await openIncident(item);}}}/>}
  {org && page === 'Alerts' && !loading && <AlertGroups key={org} base={base} services={services} onError={failed} onMonitoring={()=>switchPage('Monitoring')} onOpen={openLinkedIncident}/>}
  {org && page === 'Notifications' && !loading && <Notifications key={org} base={base} admin={admin} onOpen={openLinkedIncident} onError={failed}/>}
  {org && page === 'Collectors' && admin && !loading && <Collectors key={org} base={base} services={services} onError={failed} onPolicy={item=>setServices(list=>list.map(s=>s.id===item.id?item:s))}/>}
  {org && page === 'Team' && canAssign && <div className="columns"><section className="panel"><h2>Team members</h2>{members.map(m=><div className="service" key={m.id}><div className="avatar">{m.full_name[0]}</div><div><strong>{m.full_name}</strong><p>{m.email}</p></div><Badge value={m.role}/></div>)}</section>{admin && <Form title="Add registered user" busy={busy} label="Add member" onSubmit={e=>submit(e,body=>api(base+'/members',{method:'POST',body}))}><Input label="User email" name="email" type="email" required/><Select label="Role" name="role">{['viewer','engineer','manager','admin'].map(r=><option key={r} value={r}>{readable(r)}</option>)}</Select></Form>}</div>}
  </main></div>;
}
function App(){const [user,setUser]=useState(null);return user?<Dashboard user={user} onLogout={()=>{setTokens(null);setUser(null);}}/>:<Login onLogin={setUser}/>;}
createRoot(document.getElementById('root')).render(<App/>);
