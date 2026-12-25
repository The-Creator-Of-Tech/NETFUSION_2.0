import { useCallback, useEffect, useRef } from 'react';
import { aiStore, ChatMessage, Conversation } from '../store/ai';

export function useConversation(projectId?: string) {
  const abortControllerRef = useRef<AbortController | null>(null);
  const typingTimerRef = useRef<any>(null);

  const state = aiStore.useStore();

  // Sensitive investigation text is memory-only and cleared on project navigation.
  // Purge legacy unscoped storage without reading it.
  useEffect(() => {
    aiStore.reset();
    try {
      localStorage.removeItem("netfusion_copilot_conversations");
      localStorage.removeItem("netfusion_copilot_active_id");
    } catch {}
    return () => { abortControllerRef.current?.abort(); aiStore.reset(); };
  }, [projectId]);
  const loadConversations = useCallback(() => {}, []);
  const saveToStorage = useCallback((_conversations: Conversation[], _activeId: string | null) => {}, []);

  const createConversation = useCallback((title = 'New Investigation') => {
    const id = 'conv_' + Math.random().toString(36).substring(7);
    aiStore.addConversation(id, title);
    const updatedState = aiStore.getState();
    saveToStorage(updatedState.conversations, updatedState.activeConversationId);
    return id;
  }, [saveToStorage]);

  const selectConversation = useCallback((id: string | null) => {
    aiStore.setActiveConversationId(id);
    const updatedState = aiStore.getState();
    saveToStorage(updatedState.conversations, updatedState.activeConversationId);
  }, [saveToStorage]);

  const renameConversation = useCallback((id: string, title: string) => {
    aiStore.renameConversation(id, title);
    const updatedState = aiStore.getState();
    saveToStorage(updatedState.conversations, updatedState.activeConversationId);
  }, [saveToStorage]);

  const deleteConversation = useCallback((id: string) => {
    aiStore.deleteConversation(id);
    const updatedState = aiStore.getState();
    saveToStorage(updatedState.conversations, updatedState.activeConversationId);
  }, [saveToStorage]);

  const archiveConversation = useCallback((id: string) => {
    aiStore.archiveConversation(id);
    const updatedState = aiStore.getState();
    saveToStorage(updatedState.conversations, updatedState.activeConversationId);
  }, [saveToStorage]);

  const cancelGeneration = useCallback(() => {
    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
      abortControllerRef.current = null;
    }
    if (typingTimerRef.current) {
      clearInterval(typingTimerRef.current);
      typingTimerRef.current = null;
    }
    
    aiStore.setStreaming(false, '');
    aiStore.setLoading(false);
  }, []);

  const sendMessage = useCallback(async (
    content: string,
    projectId: string,
    netfusionContext?: any
  ) => {
    const trimmed = content.trim();
    if (!trimmed || state.isStreaming) return;

    cancelGeneration();

    let activeId = state.activeConversationId;
    if (!activeId) {
      activeId = createConversation('Investigation Chat');
    }

    const userMsgId = 'msg_u_' + Math.random().toString(36).substring(7);
    aiStore.addChatMessage('user', trimmed, { id: userMsgId });

    const assistantMsgId = 'msg_a_' + Math.random().toString(36).substring(7);
    aiStore.addChatMessage('assistant', '', { id: assistantMsgId });

    aiStore.setStreaming(true, '');
    aiStore.setLoading(true);
    aiStore.setError(null);

    const abort = new AbortController();
    abortControllerRef.current = abort;

    const startTime = Date.now();

    aiStore.setReasoning({steps: [],confidence: 0,intermediateChain: [],finalConclusion: ""});

    try {
      const activeConv = aiStore.getState().conversations.find(c => c.id === activeId);
      const history = activeConv 
        ? activeConv.messages.map(m => ({ role: m.role, content: m.content }))
        : [{ role: 'user' as const, content: trimmed }];

      const payload = {
        messages: history.filter(m=>m.content).slice(-20) // collector currently consumes latest question only
      };

      const res = await fetch(`/api/projects/${projectId}/copilot`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        signal: abort.signal,
      });

      if (!res.ok) {
        const details = await res.json().catch(()=>null);
        throw new Error(details?.error || details?.detail || `Copilot API error: Status ${res.status}`);
      }

      const responseText = await res.text();
      let assistantText = '';

      try {
        const json = JSON.parse(responseText);
        assistantText = json.answer || json.response || json.assessment || json.report || responseText;
      } catch {
        assistantText = responseText;
      }

      // Check if aborted mid-flight
      if (abort.signal.aborted) return;

      // Backend does not expose calibrated confidence, measured usage or provider details.
      // Present complete response, not simulated streaming.
      aiStore.updateMessage(assistantMsgId, { content: assistantText });
      aiStore.setStreaming(false, "");
      aiStore.setLoading(false);

    } catch (err: any) {
      if (err.name === 'AbortError') return;

      aiStore.setError(err.message || err);
      aiStore.updateMessage(assistantMsgId, {
        content: `⚠️ Failed to get AI response: ${err.message || 'Connection timeout.'}`,
        isError: true
      });
      aiStore.setStreaming(false, '');
      aiStore.setLoading(false);

      const finalState = aiStore.getState();
      saveToStorage(finalState.conversations, finalState.activeConversationId);
    } finally {
      abortControllerRef.current = null;
    }
  }, [state.activeConversationId, state.activeContext, state.activeProvider, state.activeModel, state.typingSpeed, state.isStreaming, createConversation, cancelGeneration, saveToStorage]);

  const retryResponse = useCallback(async (
    messageId: string,
    projectId: string,
    netfusionContext?: any
  ) => {
    const activeId = state.activeConversationId;
    if (!activeId) return;

    const conv = state.conversations.find(c => c.id === activeId);
    if (!conv) return;

    const msgIndex = conv.messages.findIndex(m => m.id === messageId);
    if (msgIndex === -1) return;

    // Find preceding user message
    let precedingUserMsgContent = '';
    for (let i = msgIndex - 1; i >= 0; i--) {
      if (conv.messages[i].role === 'user') {
        precedingUserMsgContent = conv.messages[i].content;
        break;
      }
    }

    if (!precedingUserMsgContent) return;

    // Remove the message we are retrying (and subsequent messages if any)
    const truncatedHistory = conv.messages.slice(0, msgIndex);
    aiStore.setChatHistory(truncatedHistory);

    await sendMessage(precedingUserMsgContent, projectId, netfusionContext);
  }, [state.activeConversationId, state.conversations, sendMessage]);

  const regenerateResponse = useCallback(async (
    messageId: string,
    projectId: string,
    netfusionContext?: any
  ) => {
    await retryResponse(messageId, projectId, netfusionContext);
  }, [retryResponse]);

  return {
    conversations: state.conversations,
    activeConversationId: state.activeConversationId,
    activeConversation: state.conversations.find(c => c.id === state.activeConversationId) || null,
    loading: state.loading,
    error: state.error,
    isStreaming: state.isStreaming,
    streamedContent: state.streamedContent,
    loadConversations,
    createConversation,
    selectConversation,
    renameConversation,
    deleteConversation,
    archiveConversation,
    sendMessage,
    cancelGeneration,
    retryResponse,
    regenerateResponse
  };
}
