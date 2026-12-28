import React, { useEffect, useRef, useState } from 'react';
import { api } from './api';

const labels = {created:'Incident opened', status_changed:'Status changed', assignment_changed:'Assignment changed', severity_changed:'Severity changed'};
const date = value => new Date(value).toLocaleString();

export function Notifications({base, admin, onOpen, onError}) {
  const [items,setItems]=useState([]);
  const [unread,setUnread]=useState(0);
  const [unreadOnly,setUnreadOnly]=useState(true);
  const [jobs,setJobs]=useState([]);
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');
  const [updated,setUpdated]=useState(null);
  const request=useRef(0);
  async function load() {
    const key=++request.current;
    try {
      const [inbox,deliveries]=await Promise.all([
        api(base+'/notifications?unread_only='+unreadOnly),
        admin?api(base+'/notification-deliveries'):Promise.resolve([])
      ]);
      if(key===request.current) {
        setItems(inbox.items);setUnread(inbox.unread);setJobs(deliveries);
        setError('');setUpdated(new Date());
      }
    } catch(e) {
      if(key===request.current){setError(e.message);onError(e);}
    }
  }
  useEffect(()=>{
    let active=true,timer;
    async function poll(){
      if(document.visibilityState==='visible'&&!busy) await load();
      if(active)timer=setTimeout(poll,5000);
    }
    poll();
    return()=>{active=false;clearTimeout(timer);request.current++;};
  },[base,admin,unreadOnly,busy]);
  async function read(item,open=false) {
    setBusy(true);setError('');
    try {
      if(!item.read_at) await api(base+'/notifications/'+item.id+'/read',{method:'POST'});
      if(open) await onOpen(item.incident_id);
      else await load();
    } catch(e){setError(e.message);onError(e);}
    finally{setBusy(false);}
  }
  return <>
    <section className="panel">
      <div className="section-head"><div><h2>Incident inbox</h2><small>{unread} unread · {error?'Refresh interrupted':updated?'Live · '+updated.toLocaleTimeString():'Connecting…'}</small></div>
      <div className="filters"><select aria-label="Notification filter" value={unreadOnly?'unread':'all'} disabled={busy} onChange={e=>{request.current++;setItems([]);setUnreadOnly(e.target.value==='unread');}}><option value="unread">Unread</option><option value="all">All activity</option></select><button className="secondary" onClick={load} disabled={busy}>Refresh</button></div></div>
      {error&&<p className="error" role="alert">{error}</p>}
      <div className="table-wrap"><table><thead><tr><th>Incident</th><th>Activity</th><th>Time</th><th>Read state</th><th>Action</th></tr></thead><tbody>
      {items.map(item=><tr key={item.id}><td><button className="text-button" disabled={busy} onClick={()=>read(item,true)}>{item.title}</button></td><td>{labels[item.action]||item.action}</td><td>{date(item.created_at)}</td><td><span className={'badge '+(item.read_at?'normal':'high')}>{item.read_at?'Read':'Unread'}</span></td><td>{!item.read_at&&<button className="secondary" disabled={busy} onClick={()=>read(item)}>Mark read</button>}</td></tr>)}
      </tbody></table>{!items.length&&<p className="empty">{unreadOnly?'No unread notifications.':'No incident activity yet.'}</p>}</div>
      <small>Up to 100 recent notifications. Read status is private to your account.</small>
    </section>
    {admin&&<section className="panel"><div className="section-head"><div><h2>External delivery history</h2><small>Operator-configured Slack and email. No destination credentials are displayed.</small></div></div>
      <div className="table-wrap"><table><thead><tr><th>Channel</th><th>State</th><th>Attempts</th><th>Queued</th><th>Next attempt / finished</th><th>Result</th></tr></thead><tbody>{jobs.map(job=><tr key={job.id}><td>{job.channel}</td><td><span className={'badge '+(job.state==='sent'?'normal':job.state==='failed'?'critical':'learning')}>{job.state}</span></td><td>{job.attempts}/5</td><td>{date(job.created_at)}</td><td>{date(job.finished_at||job.next_attempt_at)}</td><td>{job.error_code||'—'}</td></tr>)}</tbody></table>{!jobs.length&&<p className="empty">No external jobs. In-app notifications work without external configuration.</p>}</div>
    </section>}
  </>;
}
