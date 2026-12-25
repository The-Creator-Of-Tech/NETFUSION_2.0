"use client";

import { useState, useEffect, useCallback, useRef } from "react";
import CopilotSidebar from "./CopilotSidebar";
import { useNetfusionContext } from "./NetfusionContextProvider";

interface Props {
  projectId: string;
  children: React.ReactNode;
}

const DEFAULT_WIDTH = 420;
const MIN_WIDTH = 340;
const MAX_WIDTH = 750;

export default function CopilotWrapper({ projectId, children }: Props) {
  const [open, setOpen] = useState(false);
  const [width, setWidth] = useState(DEFAULT_WIDTH);
  const [isResizing, setIsResizing] = useState(false);
  const { netfusionContext } = useNetfusionContext();
  const wrapperRef = useRef<HTMLDivElement>(null);

  // Initialize state from localStorage
  useEffect(() => {
    try {
      const storedOpen = localStorage.getItem("netfusion_copilot_open");
      if (storedOpen === "true") {
        setOpen(true);
      }
      const storedWidth = localStorage.getItem("netfusion_copilot_width");
      if (storedWidth) {
        const parsed = parseInt(storedWidth, 10);
        if (!isNaN(parsed) && parsed >= MIN_WIDTH && parsed <= MAX_WIDTH) {
          setWidth(parsed);
        }
      }
    } catch {
      // ignore
    }
  }, []);

  const handleSetOpen = useCallback((val: boolean | ((prev: boolean) => boolean)) => {
    setOpen((prev) => {
      const next = typeof val === "function" ? val(prev) : val;
      try {
        localStorage.setItem("netfusion_copilot_open", String(next));
      } catch {
        // ignore
      }
      return next;
    });
  }, []);

  const toggleCopilot = useCallback(() => {
    handleSetOpen((v) => !v);
  }, [handleSetOpen]);

  const handleWidthChange = useCallback((newWidth: number) => {
    const clamped = Math.min(Math.max(newWidth, MIN_WIDTH), MAX_WIDTH);
    setWidth(clamped);
    try {
      localStorage.setItem("netfusion_copilot_width", String(clamped));
    } catch {
      // ignore
    }
  }, []);

  // Global Keyboard Shortcuts (Cmd+K, Ctrl+K, Alt+A)
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        toggleCopilot();
      } else if (e.altKey && e.key.toLowerCase() === "a") {
        e.preventDefault();
        toggleCopilot();
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [toggleCopilot]);

  useEffect(()=>{window.addEventListener("netfusion:toggle-copilot",toggleCopilot);return()=>window.removeEventListener("netfusion:toggle-copilot",toggleCopilot);},[toggleCopilot]);

  // Drag Resizing logic
  const handleMouseDown = useCallback(
    (e: React.MouseEvent) => {
      e.preventDefault();
      setIsResizing(true);

      const startX = e.clientX;
      const startWidth = width;

      const handleMouseMove = (moveEvent: MouseEvent) => {
        const deltaX = startX - moveEvent.clientX;
        handleWidthChange(startWidth + deltaX);
      };

      const handleMouseUp = () => {
        setIsResizing(false);
        window.removeEventListener("mousemove", handleMouseMove);
        window.removeEventListener("mouseup", handleMouseUp);
      };

      window.addEventListener("mousemove", handleMouseMove);
      window.addEventListener("mouseup", handleMouseUp);
    },
    [width, handleWidthChange]
  );


  return (
    <div ref={wrapperRef} className="flex flex-1 min-w-0 overflow-hidden relative">
      {/* Main content area */}
      <div
        className={`nf-copilot-content flex flex-1 min-w-0 overflow-hidden ${
          isResizing ? "" : "transition-[margin] duration-300 ease-[cubic-bezier(0.16,1,0.3,1)]"
        }`}
        style={{ marginRight: open ? `min(${width}px, 45vw)` : 0 }}
      >
        {children}
      </div>

      {open && (
        <div
          className="fixed inset-0 z-35 bg-black/20 backdrop-blur-[1px] lg:hidden"
          onClick={() => handleSetOpen(false)}
        />
      )}

      <CopilotSidebar
        projectId={projectId}
        open={open}
        width={width}
        onClose={() => handleSetOpen(false)}
        onMouseDownResize={handleMouseDown}
        isResizing={isResizing}
        netfusionContext={netfusionContext ?? undefined}
      />

    </div>
  );
}

