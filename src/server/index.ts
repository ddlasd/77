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
async function collect(key: typeof sources[number], env:LiveEnv, now:number){
 const iso=(ms:number)=>new Date(ms).toISOString()
 const cf=async(path:string,body?:object)=>{
  const r=await fetch('https://api.cloudflare.com/client/v4'+path,{
   method:body?'POST':'GET',headers:{Authorization:'Bearer '+env.METRICS_READ,'Content-Type':'application/json'},
   body:body?JSON.stringify(body):undefined,redirect:'error',signal:AbortSignal.timeout(18000)})
  if(!r.ok)throw Error('HTTP '+r.status)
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
  const r=await fetch('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',{signal:AbortSignal.timeout(25000)})
  if(!r.ok)throw Error('KEV '+r.status)
  const d:any=await r.json()
  if(!d.vulnerabilities?.length)throw Error('Empty catalog')
  return {events:d.vulnerabilities.sort((a:any,b:any)=>b.dateAdded.localeCompare(a.dateAdded)).slice(0,6).map(({dateAdded,cveID,vendorProject,product}:any)=>({dateAdded,cveID,vendorProject,product}))}
 }
 const [pairs,origins,series,products]=await Promise.all(['top/attacks','top/locations/origin','timeseries','summary/mitigation_product'].map(async p=>(await cf('/radar/attacks/layer7/'+p+'?dateRange=1d&format=json')).result))
 if(!pairs.top_0?.length||!origins.top_0?.length||!series.serie_0?.values?.length||!products.summary_0?.WAF)throw Error('Incomplete radar')
 return {pairs:pairs.top_0,origins:origins.top_0,trend:series.serie_0,products:products.summary_0,period:series.meta.dateRange[0]}
}
export default {
 async scheduled(event:ScheduledController,env:LiveEnv){
  const now=event.scheduledTime,minute=new Date(now).getUTCMinutes()
  await Promise.all(sources.map(async key=>{
   if(minute%({site:5,radar:15,kev:60}[key]))return
   try{
    const data=await collect(key,env,now)
    await env.SECURITY.put(key,JSON.stringify({updated:Date.now(),data}))
   }catch{console.error('Refresh failed',key)}
  }))
 },
 async fetch(request:Request,env:LiveEnv):Promise<Response>{
  if(new URL(request.url).pathname==='/api/security'){
   const entries=await Promise.all(sources.map(async key=>[key,await env.SECURITY.get(key,'json')]))
   return Response.json(Object.fromEntries(entries),{headers:{'Cache-Control':'public, max-age=30, s-maxage=60'}})
  }
  return (await routePartykitRequest(request,{...env}))||new Response('Not Found',{status:404})
 }
} satisfies ExportedHandler<LiveEnv>;
