import React, {useEffect, useState} from 'react';
import {api, hasSession} from './api';

const date = value => new Date(value).toLocaleString();
const labels = {latency_ms: 'Latency (ms)', error_rate_percent: 'Error rate (%)', cpu_percent: 'CPU (%)'};

export function Collectors({base, services, onError, onPolicy}) {
  const [service, setService] = useState(services[0]?.id || '');
  if (!services.length) return <section className="panel"><p>Register a service before configuring collectors.</p></section>;
  return <>
    <section className="panel"><label>Service<select value={service} onChange={e=>setService(e.target.value)}>
      {services.map(s=><option key={s.id} value={s.id}>{s.name}</option>)}
    </select></label></section>
    {service && <Automation key={'policy-'+service} path={base+'/services/'+service+'/automation'} enabled={!!services.find(s=>s.id===service)?.auto_incidents} onError={onError} onPolicy={onPolicy}/>}
    {service && <CollectorKeys key={service} path={base+'/services/'+service+'/collectors'} onError={onError}/>}
  </>;
}

function Automation({path,enabled,onError,onPolicy}){
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');
  async function toggle(){
    if(!enabled && !window.confirm('Enable automatic high-severity incident creation for anomalies in this service?')) return;
    setBusy(true);setError('');
    try{
      const service=await api(path,{method:'PATCH',body:{auto_incidents:!enabled}});
      onPolicy(service);
    }catch(e){setError(e.message);onError(e);}
    finally{setBusy(false);}
  }
  return <section className="panel">
    <div className="section-head"><div><h2>Automatic incident response</h2><small>One active automated incident per metric; later anomalies link to it.</small></div><span className={'badge '+(enabled?'normal':'learning')}>{enabled?'Enabled':'Disabled'}</span></div>
    <button className="secondary" disabled={busy} onClick={toggle}>{enabled?'Disable automation':'Enable automation'}</button>
    {error && <p className="error" role="alert">{error}</p>}
  </section>;
}

function CollectorKeys({path,onError}) {
  const [keys,setKeys]=useState([]);
  const [name,setName]=useState('');
  const [issued,setIssued]=useState(null);
  const [busy,setBusy]=useState(true);
  const [error,setError]=useState('');
  const [version,setVersion]=useState(0);
  useEffect(()=>{
    let active=true;
    setBusy(true);
    api(path).then(data=>{if(active)setKeys(data);}).catch(e=>{if(active){setError(e.message);onError(e);}}).finally(()=>{if(active)setBusy(false);});
    return ()=>{active=false;};
  },[path,version]);
  async function issue(e) {
    e.preventDefault();setBusy(true);setError('');
    try {
      const result=await api(path,{method:'POST',body:{name}});
      setIssued(result);setName('');setVersion(v=>v+1);
    } catch(e){setError(e.message);onError(e);setBusy(false);}
  }
  async function revoke(key) {
    if(!window.confirm('Revoke this collector key? Its monitoring agent will stop submitting readings.'))return;
    setBusy(true);setError('');
    try {await api(path+'/'+key.id+'/revoke',{method:'POST'});if(issued?.id===key.id)setIssued(null);setVersion(v=>v+1);}
    catch(e){setError(e.message);onError(e);setBusy(false);}
  }
  return <>
    <form className="panel form" onSubmit={issue}>
      <h2>Issue collector key</h2><p className="muted">Keys permit metric ingestion for this service only and expire after 90 days.</p>
      <label>Collector name<input required maxLength={80} value={name} onChange={e=>setName(e.target.value)}/></label>
      <button disabled={busy || !!issued}>Issue key</button>
    </form>
    {issued && <section className="panel form" role="status"><h2>Save your new key privately</h2><p>This key will only be displayed once. Do not put it in source code or screenshots.</p>
      <label>Collector key<input readOnly value={issued.token} autoComplete="off" spellCheck={false} onFocus={e=>e.target.select()}/></label>
      <p className="muted">Expires {date(issued.expires_at)}</p><button className="secondary" onClick={()=>setIssued(null)}>I have saved the key</button>
    </section>}
    {error && <p className="error" role="alert">{error}</p>}
    <section className="panel"><div className="section-head"><h2>Collector keys</h2><button className="secondary" disabled={busy} onClick={()=>setVersion(v=>v+1)}>Refresh keys</button></div>
      <div className="table-wrap"><table><thead><tr><th>Collector</th><th>Expires</th><th>Status</th><th>Action</th></tr></thead><tbody>
      {keys.map(k=>{const status=k.revoked_at?'Revoked':new Date(k.expires_at)<=new Date()?'Expired':'Active';return <tr key={k.id}><td>{k.name}</td><td>{date(k.expires_at)}</td><td><span className={'badge '+(status==='Active'?'normal':'high')}>{status}</span></td><td>{status==='Active'&&<button className="secondary" disabled={busy} onClick={()=>revoke(k)}>Revoke</button>}</td></tr>;})}</tbody></table>
      {!keys.length&&<p className="empty">{busy?'Loading keys…':'No collector keys yet.'}</p>}</div>
    </section>
  </>;
}

export function AlertGroups({base,services,onError,onMonitoring,onOpen}) {
  const [groups,setGroups]=useState([]);
  const [loading,setLoading]=useState(true);
  const [error,setError]=useState('');
  const [version,setVersion]=useState(0);
  const [updated,setUpdated]=useState(null);
  useEffect(()=>{
    let active=true,timer;
    async function poll(){
      if(document.visibilityState==='visible'){
        try {
          const data=await api(base+'/alert-groups');
          if(active){setGroups(data);setError('');setUpdated(new Date());}
        }catch(e){if(active){setError(e.message);if(!hasSession())onError(e);}}
        finally{if(active)setLoading(false);}
      }
      if(active) timer=setTimeout(poll,5000);
    }
    poll();
    return ()=>{active=false;clearTimeout(timer);};
  },[base,version]);
  return <section className="panel">
    <div className="section-head"><div><h2>Correlated anomalies</h2><small>Grouped by service and metric in five-minute windows</small><small className="live-state" role="status">{error?'Refresh interrupted':updated?'Live · updated '+updated.toLocaleTimeString():'Connecting…'}</small></div><div className="filters"><button className="secondary" onClick={onMonitoring}>View monitoring</button><button className="secondary" disabled={loading} onClick={()=>setVersion(v=>v+1)}>Refresh alerts</button></div></div>
    {error && <p className="error" role="alert">{error}</p>}
    <div className="table-wrap"><table><thead><tr><th>Service</th><th>Metric</th><th>Signals</th><th>Peak value</th><th>Peak / threshold</th><th>Last observed</th><th>Incident</th></tr></thead><tbody>
    {groups.map(g=><tr key={g.id}><td>{services.find(s=>s.id===g.service_id)?.name||'Registered service'}</td><td>{labels[g.metric]}</td><td><span className="badge high">{g.sample_count}</span></td><td>{g.peak_value.toFixed(2)}</td><td>{g.peak_ratio.toFixed(2)}×</td><td>{date(g.last_seen)}</td><td>{g.incident_id?<button className="text-button" onClick={()=>onOpen(g.incident_id)}>View incident</button>:'—'}</td></tr>)}</tbody></table>
    {!groups.length&&<p className="empty">{loading?'Loading alerts…':'No correlated anomalies yet.'}</p>}</div>
    <small className="footnote">Groups link to the latest automated incident when enabled. Review individual observations in Monitoring.</small>
  </section>;
}
