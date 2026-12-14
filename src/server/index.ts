import { routePartykitRequest, Server } from "partyserver";

import type { OutgoingMessage, Position } from "../shared";
import type { Connection, ConnectionContext } from "partyserver";

// This is the state that we'll store on each connection
type ConnectionState = {
  position: Position;
};

export class Globe extends Server {
  onConnect(conn: Connection<ConnectionState>, ctx: ConnectionContext) {
    // Whenever a fresh connection is made, we'll
    // send the entire state to the new connection

    // First, let's extract the position from the Cloudflare headers
    const latitude = ctx.request.cf?.latitude as string | undefined;
    const longitude = ctx.request.cf?.longitude as string | undefined;
    if (!latitude || !longitude) {
      console.warn(`Missing position information for connection ${conn.id}`);
      return;
    }
    const position = {
      lat: parseFloat(latitude),
      lng: parseFloat(longitude),
      id: conn.id,
    };
    // And save this on the connection's state
    conn.setState({
      position,
    });

    // Now, let's send the entire state to the new connection
    for (const connection of this.getConnections<ConnectionState>()) {
      try {
        conn.send(
          JSON.stringify({
            type: "add-marker",
            // eslint-disable-next-line @typescript-eslint/no-non-null-assertion
            position: connection.state!.position,
          } satisfies OutgoingMessage),
        );

        // And let's send the new connection's position to all other connections
        if (connection.id !== conn.id) {
          connection.send(
            JSON.stringify({
              type: "add-marker",
              position,
            } satisfies OutgoingMessage),
          );
        }
      } catch {
        this.onCloseOrError(conn);
      }
    }
  }

  // Whenever a connection closes (or errors), we'll broadcast a message to all
  // other connections to remove the marker.
  onCloseOrError(connection: Connection) {
    this.broadcast(
      JSON.stringify({
        type: "remove-marker",
        id: connection.id,
      } satisfies OutgoingMessage),
      [connection.id],
    );
  }

  onClose(connection: Connection): void | Promise<void> {
    this.onCloseOrError(connection);
  }

  onError(connection: Connection): void | Promise<void> {
    this.onCloseOrError(connection);
  }
}

type LiveEnv = Env & { METRICS_READ: string; SECURITY: KVNamespace }
const sources = ['site','radar','kev'] as const
async function collect(key: typeof sources[number], env:LiveEnv, now:number, previous:any){
 const iso=(ms:number)=>new Date(ms).toISOString()
 const cf=async(path:string,body?:object)=>{
  const r=await fetch('https://api.cloudflare.com/client/v4'+path,{
   method:body?'POST':'GET',headers:{Authorization:'Bearer '+env.METRICS_READ,'Content-Type':'application/json','User-Agent':'mbky.net metrics/1.0'},
   body:body?JSON.stringify(body):undefined,redirect:'manual',signal:AbortSignal.timeout(18000)})
  if(!r.ok){const err:any=await r.json().catch(()=>({}));throw Error('HTTP '+r.status+' '+Number(err.errors?.[0]?.code||0))}
  const d:any=await r.json()
  if(d.errors?.length)throw Error('API rejected query')
  return d
 }
 if(key==='site'){
  const end=iso(now-300000),start=iso(now-86100000)
  const d=await cf('/graphql',{query:'query($zone:String!, $from:Time!, $to:Time!){viewer{zones(filter:{zoneTag:$zone}){firewallEventsAdaptive(limit:1000,filter:{datetime_geq:$from,datetime_lt:$to,action:"block"}){action}}}}',variables:{zone:'f0c7fe45185bcd5e12fb407a4bdc72c2',from:start,to:end}})
  return {blocks:d.data.viewer.zones[0].firewallEventsAdaptive.length,start,end}
 }
 if(key==='kev'){
  const r=await fetch('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',{signal:AbortSignal.timeout(25000),headers:previous?.related&&previous.etag?{'If-None-Match':previous.etag}:{}})
  if(r.status===304)return previous
  if(!r.ok)throw Error('KEV '+r.status)
  const d:any=await r.json()
  if(!d.vulnerabilities?.length)throw Error('Empty catalog')
  const watch=new Set(["CVE-2020-1472","CVE-2021-26084","CVE-2021-3156","CVE-2021-4034","CVE-2022-27666","CVE-2021-33044","CVE-2021-33045","CVE-2022-26134","CVE-2022-26138","CVE-2022-3236"])
  const related=d.vulnerabilities.filter((v:any)=>watch.has(v.cveID)).map(({dateAdded,cveID,vendorProject,product}:any)=>({dateAdded,cveID,vendorProject,product}))
  return {related,etag:r.headers.get("etag"),events:d.vulnerabilities.sort((a:any,b:any)=>a.dateAdded<b.dateAdded?1:a.dateAdded>b.dateAdded?-1:0).slice(0,6).map(({dateAdded,cveID,vendorProject,product}:any)=>({dateAdded,cveID,vendorProject,product}))}
 }
 const layer='layer7'
 const [pairs,origins,series,products]=await Promise.all(['top/attacks','top/locations/origin','timeseries','summary/mitigation_product'].map(async p=>(await cf('/radar/attacks/'+layer+'/'+p+'?dateRange=1d&format=json')).result))
 if(!pairs.top_0?.length||!origins.top_0?.length||!series.serie_0?.values?.length||!products.summary_0)throw Error('Incomplete radar')
 const metrics={pairs:pairs.top_0,origins:origins.top_0,trend:series.serie_0,products:products.summary_0,period:series.meta.dateRange[0]}
 return metrics
}
async function cached(env:LiveEnv):Promise<Record<string,any>>{
 const file=await env.SECURITY.get<Record<string,any>>('latest','json')
 if(file)return Object.fromEntries(sources.map(key=>[key,file[key]]))
 return Object.fromEntries(await Promise.all(sources.map(async key=>[key,await env.SECURITY.get(key,'json')])))
}
export default {
 async scheduled(event:ScheduledController,env:LiveEnv){
  const values=await cached(env)
  const failures:Record<string,string>={}
  await Promise.all(sources.map(async key=>{
   try{
    const data=await collect(key,env,event.scheduledTime,values[key]?.data)
    values[key]={updated:Date.now(),data}
    }catch(e){const msg=String(e); failures[key]=/^Error: (HTTP \d+ \d+|KEV \d+|API rejected query|Incomplete radar)$/.test(msg)?msg:msg.replace(/cfut_[\w-]+/g,'[hidden]').slice(0,100);console.error('Refresh failed',key,failures[key])}
  }))
  await env.SECURITY.put('latest',JSON.stringify(values),{metadata:{failures,checked:new Date().toISOString()}})
 },
 async fetch(request:Request,env:LiveEnv):Promise<Response>{
  if(new URL(request.url).pathname==='/api/security'){
   const values=await cached(env)
   if(values.kev?.data)delete values.kev.data.etag
   return Response.json(values,{headers:{'Cache-Control':'public, max-age=0, s-maxage=10'}})
  }
  return (await routePartykitRequest(request,{...env}))||new Response('Not Found',{status:404})
 }
} satisfies ExportedHandler<LiveEnv>;
