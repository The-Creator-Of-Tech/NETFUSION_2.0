import ReviewWorkflowClient from "@/components/review-workflow/ReviewWorkflowClient";
import {requireProjectPage} from "@/lib/project-page-access";
export default async function Page({params}:{params:Promise<{id:string,playbookId:string}>}){const {id,playbookId}=await params;const {role}=await requireProjectPage(id);return <ReviewWorkflowClient projectId={id} role={role} mode="executions" executionId={playbookId}/>;}
