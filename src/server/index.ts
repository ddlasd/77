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
const sources = ['site','radar','kev','ddos'] as const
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
  const r=await fetch('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',{signal:AbortSignal.timeout(25000),headers:previous?.etag?{'If-None-Match':previous.etag}:{}})
  if(r.status===304)return previous
  if(!r.ok)throw Error('KEV '+r.status)
  const d:any=await r.json()
  if(!d.vulnerabilities?.length)throw Error('Empty catalog')
  return {etag:r.headers.get("etag"),events:d.vulnerabilities.sort((a:any,b:any)=>a.dateAdded<b.dateAdded?1:a.dateAdded>b.dateAdded?-1:0).slice(0,6).map(({dateAdded,cveID,vendorProject,product}:any)=>({dateAdded,cveID,vendorProject,product}))}
 }
 const layer=key==='ddos'?'layer3':'layer7'
 const [pairs,origins,series,products]=await Promise.all(['top/attacks','top/locations/origin','timeseries',key==='ddos'?'summary/vector':'summary/mitigation_product'].map(async p=>(await cf('/radar/attacks/'+layer+'/'+p+'?dateRange=1d&format=json')).result))
 if(!pairs.top_0?.length||!origins.top_0?.length||!series.serie_0?.values?.length||!products.summary_0)throw Error('Incomplete radar')
 const metrics={pairs:pairs.top_0,origins:origins.top_0,trend:series.serie_0,products:products.summary_0,period:series.meta.dateRange[0]}
 return key==="ddos"?{ddos:metrics}:metrics
}
async function cached(env:LiveEnv):Promise<Record<string,any>>{
 const file=await env.SECURITY.get<Record<string,any>>('latest','json')
 if(file)return file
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
  const end=new Date(event.scheduledTime).toISOString().slice(0,10)
  const day=new Date(event.scheduledTime-86400000).toISOString().slice(0,10)
  const history=values.history?.data?.history||{"2026-12-13":[{"originCountryAlpha2":"BR","originCountryName":"Brazil","targetCountryName":"United States","targetCountryAlpha2":"US","value":"6.41126"},{"originCountryAlpha2":"BR","originCountryName":"Brazil","targetCountryName":"Hong Kong","targetCountryAlpha2":"HK","value":"4.094815"},{"originCountryAlpha2":"US","originCountryName":"United States","targetCountryName":"United States","targetCountryAlpha2":"US","value":"3.05047"},{"originCountryAlpha2":"US","originCountryName":"United States","targetCountryName":"Hong Kong","targetCountryAlpha2":"HK","value":"2.432813"},{"originCountryAlpha2":"BR","originCountryName":"Brazil","targetCountryName":"Cyprus","targetCountryAlpha2":"CY","value":"2.332848"}],"2026-12-12":[{"originCountryAlpha2":"BR","originCountryName":"Brazil","targetCountryName":"United States","targetCountryAlpha2":"US","value":"4.541379"},{"originCountryAlpha2":"US","originCountryName":"United States","targetCountryName":"United States","targetCountryAlpha2":"US","value":"2.96222"},{"originCountryAlpha2":"BR","originCountryName":"Brazil","targetCountryName":"Hong Kong","targetCountryAlpha2":"HK","value":"2.864688"},{"originCountryAlpha2":"US","originCountryName":"United States","targetCountryName":"Hong Kong","targetCountryAlpha2":"HK","value":"2.079294"},{"originCountryAlpha2":"RU","originCountryName":"Russian Federation","targetCountryName":"Hong Kong","targetCountryAlpha2":"HK","value":"2.076143"}],"2026-12-11":[{"originCountryAlpha2":"BR","originCountryName":"Brazil","targetCountryName":"United States","targetCountryAlpha2":"US","value":"6.589855"},{"originCountryAlpha2":"US","originCountryName":"United States","targetCountryName":"United States","targetCountryAlpha2":"US","value":"2.20879"},{"originCountryAlpha2":"BR","originCountryName":"Brazil","targetCountryName":"Vietnam","targetCountryAlpha2":"VN","value":"1.703851"},{"originCountryAlpha2":"US","originCountryName":"United States","targetCountryName":"Hong Kong","targetCountryAlpha2":"HK","value":"1.319819"},{"originCountryAlpha2":"BD","originCountryName":"Bangladesh","targetCountryName":"United States","targetCountryAlpha2":"US","value":"1.07823"}],"2026-12-10":[{"originCountryAlpha2":"BR","originCountryName":"Brazil","targetCountryName":"United States","targetCountryAlpha2":"US","value":"6.200079"},{"originCountryAlpha2":"US","originCountryName":"United States","targetCountryName":"United States","targetCountryAlpha2":"US","value":"3.58082"},{"originCountryAlpha2":"BR","originCountryName":"Brazil","targetCountryName":"Vietnam","targetCountryAlpha2":"VN","value":"1.838463"},{"originCountryAlpha2":"US","originCountryName":"United States","targetCountryName":"Hong Kong","targetCountryAlpha2":"HK","value":"1.051981"},{"originCountryAlpha2":"IN","originCountryName":"India","targetCountryName":"United States","targetCountryAlpha2":"US","value":"1.049762"}],"2026-12-09":[{"originCountryAlpha2":"US","originCountryName":"United States","targetCountryName":"Hong Kong","targetCountryAlpha2":"HK","value":"13.030748"},{"originCountryAlpha2":"TW","originCountryName":"Taiwan","targetCountryName":"Hong Kong","targetCountryAlpha2":"HK","value":"4.414953"},{"originCountryAlpha2":"BR","originCountryName":"Brazil","targetCountryName":"United States","targetCountryAlpha2":"US","value":"2.743971"},{"originCountryAlpha2":"BR","originCountryName":"Brazil","targetCountryName":"Hong Kong","targetCountryAlpha2":"HK","value":"2.668211"},{"originCountryAlpha2":"HK","originCountryName":"Hong Kong","targetCountryName":"Hong Kong","targetCountryAlpha2":"HK","value":"2.493375"}],"2026-12-08":[{"originCountryAlpha2":"BR","originCountryName":"Brazil","targetCountryName":"United States","targetCountryAlpha2":"US","value":"11.531825"},{"originCountryAlpha2":"US","originCountryName":"United States","targetCountryName":"United States","targetCountryAlpha2":"US","value":"7.410282"},{"originCountryAlpha2":"SG","originCountryName":"Singapore","targetCountryName":"United States","targetCountryAlpha2":"US","value":"4.46514"},{"originCountryAlpha2":"IN","originCountryName":"India","targetCountryName":"United States","targetCountryAlpha2":"US","value":"3.660935"},{"originCountryAlpha2":"BD","originCountryName":"Bangladesh","targetCountryName":"United States","targetCountryAlpha2":"US","value":"2.068992"}],"2026-12-07":[{"originCountryAlpha2":"US","originCountryName":"United States","targetCountryName":"United States","targetCountryAlpha2":"US","value":"5.937697"},{"originCountryAlpha2":"BR","originCountryName":"Brazil","targetCountryName":"United States","targetCountryAlpha2":"US","value":"5.463811"},{"originCountryAlpha2":"US","originCountryName":"United States","targetCountryName":"Hong Kong","targetCountryAlpha2":"HK","value":"3.25552"},{"originCountryAlpha2":"SG","originCountryName":"Singapore","targetCountryName":"United States","targetCountryAlpha2":"US","value":"2.478729"},{"originCountryAlpha2":"RO","originCountryName":"Romania","targetCountryName":"United States","targetCountryAlpha2":"US","value":"2.426892"}]}
  if(!history[day]){
   try{
    const r=await fetch('https://api.cloudflare.com/client/v4/radar/attacks/layer3/top/attacks?dateStart='+day+'T00:00:00Z&dateEnd='+end+'T00:00:00Z',{headers:{Authorization:'Bearer '+env.METRICS_READ},redirect:'manual',signal:AbortSignal.timeout(15000)})
    const d:any=await r.json()
    if(r.ok&&d.result?.top_0?.length)history[day]=d.result.top_0
   }catch{console.error('History unavailable')}
  }
  values.history={updated:Date.now(),data:{history:Object.fromEntries(Object.keys(history).sort().slice(-7).map(k=>[k,history[k]]))}}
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
