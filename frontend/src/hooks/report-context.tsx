"use client";
import {createContext,useContext,useState,type ReactNode} from "react";
import {ReportsStore} from "@/store/reports";
import type {ReportRow} from "@/types/reports";
const Context=createContext<ReportsStore|null>(null);
export function ReportProvider({initialReports,children}:{initialReports:ReportRow[];children:ReactNode}){
 const [store]=useState(()=>{const s=new ReportsStore();s.setReports(initialReports);s.setTotal(initialReports.length);return s;});
 return <Context.Provider value={store}>{children}</Context.Provider>;
}
export function useScopedReportsStore(){const s=useContext(Context);if(!s)throw Error("Reports require a project provider");return s;}
