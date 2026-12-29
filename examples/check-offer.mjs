// MadeByDevX · Node 20+ · read the public Token Check challenge once, without a wallet.
// Node fetch can have its own header limit. An unreadable reply is inconclusive.
// valueBytes measures the field alone. lineBytes includes the field name, separator and CRLF.
// Compare the count your HTTP library uses with its configured limit. This does not test a paid response.
// From the repository root import {inspectOffer} from "./examples/check-offer.mjs" and call await inspectOffer(8190).

export async function inspectOffer(fieldLimit=8190,get=fetch){
 if(!Number.isSafeInteger(fieldLimit)||fieldLimit<1||fieldLimit>1048576)return {ok:false,state:'invalid field limit'}
 const url='https://tokencheck.madebydevx.com/v1/token/verdict'
 try{
  const r=await get(url,{method:'GET',credentials:'omit',referrerPolicy:'no-referrer',redirect:'error',signal:AbortSignal.timeout(10000)})
  await r.body?.cancel()
  if(r.status!==402)return {ok:false,state:'expected a payment challenge',status:r.status}
  const header=r.headers.get('payment-required')
  if(!header||header.length>65536||!/^[A-Za-z0-9+/]+={0,2}$/.test(header))return {ok:false,state:'invalid challenge'}
  const bytes=Buffer.from(header,'base64')
  if(bytes.toString('base64').replace(/=+$/,'')!==header.replace(/=+$/,''))return {ok:false,state:'invalid encoding'}
  const v=JSON.parse(bytes.toString('utf8'))
  if(v?.x402Version!==2||v?.resource?.url!==url||!Array.isArray(v.accepts)||!v.accepts.some(x=>x?.scheme==='exact'&&typeof x.network==='string'&&x.network.length>0&&typeof x.amount==='string'&&/^[1-9]\d*$/.test(x.amount)))return {ok:false,state:'unrecognized offer'}
  const valueBytes=Buffer.byteLength(header),lineBytes=valueBytes+Buffer.byteLength('Payment-Required: \r\n')
  return {ok:true,valueBytes,lineBytes,fieldLimit,valueFits:valueBytes<=fieldLimit,lineFits:lineBytes<=fieldLimit}
 }catch{return {ok:false,state:'challenge unreadable'}}
}
