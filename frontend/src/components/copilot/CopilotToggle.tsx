"use client";
export default function CopilotToggle(){return <button className="nf-button !text-xs" aria-label="Open AI Copilot (Ctrl+K)" title="Optional AI assistant (Ctrl+K)" onClick={()=>window.dispatchEvent(new Event("netfusion:toggle-copilot"))}>Copilot</button>;}
