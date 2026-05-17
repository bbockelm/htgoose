"use client";

import GroupEditor from "../../../components/GroupEditor";
import ChatPanel from "../../../components/ChatPanel";

export default function NewGroupPage() {
  return (
    <>
      <GroupEditor />
      <div style={{ marginTop: "1.25rem" }}>
        <ChatPanel contextHint="Ask the assistant to suggest a constraint or compare entries…" />
      </div>
    </>
  );
}
