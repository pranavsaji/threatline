import { agentPrompt } from '@threatline/prompts';

/** Bundled by build.mjs to write agent/prompt.md (the Rovo agent's `prompt: resource:…`), with the chat-only lines. */
export const text = `${agentPrompt({ chat: true })}\n`;
