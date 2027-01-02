import {bloodText,taskCatalog,wireId} from "@aimp-relay/protocol";
// Versioned, signed text delivery. Legacy readers display the fixed message.
// A plain sentence (including identical model output) never signals failure.
export const failureText=Object.freeze(taskCatalog);
export type TaskFailure=keyof typeof failureText;
export function isTaskFailure(value:unknown):value is TaskFailure{
 return typeof value==='string'&&Object.hasOwn(failureText,value);
}
export function failureId(code:TaskFailure,nonce:string){
 if(!isTaskFailure(code)||!wireId("nonce",nonce))throw Error('invalid_task_failure');
 return 'evt_f1_'+code+'_'+nonce;
}
export function readFailure(id:string,body:string){
 if(typeof id!=="string"||id.length>128)return;
 const code=bloodText("task_failure",128,id);
 return isTaskFailure(code)&&body===failureText[code]?code:undefined;
}
