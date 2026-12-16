#!/usr/bin/env -S PYTHONDONTWRITEBYTECODE=1 python3

"""Immutable timeline reconstruction and export formatters for OSPal Vault sessions."""

import json
import re

from backend.db import fEpochFromDateNative, fFormatDateDisplay


def fExtractToolSummary(pToolName, pArguments):
  """Builds a concise human-readable command or action summary for a tool call."""
  try:
    dArgs = pArguments if isinstance(pArguments, dict) else {}
    vTool = str(pToolName or "")
    if vTool == "shell.exec":
      return str(dArgs.get("command") or "")
    if vTool in ("remote.exec", "remote.exec_stream"):
      vHost = str(dArgs.get("host_id") or "remote")
      return "[" + vHost + "] " + str(dArgs.get("command") or "")
    if vTool == "script.run":
      vScriptType = str(dArgs.get("script_type") or "script")
      return "script.run (" + vScriptType + ")"
    if vTool == "inventory.search":
      return "inventory.search: " + str(dArgs.get("query") or "")
    if vTool in ("web.search", "web.fetch"):
      return vTool + ": " + str(dArgs.get("query") or dArgs.get("url") or "")
    if vTool == "skill.use":
      vName = str(dArgs.get("name") or dArgs.get("skill") or "")
      vFile = str(dArgs.get("file") or "")
      return "skill.use: " + vName + (" (" + vFile + ")" if vFile else "")
    if vTool == "company.select":
      return "company.select: " + str(dArgs.get("company") or "")
    if vTool == "report.findings":
      vSeverity = str(dArgs.get("severity") or "Info")
      vTitle = str(dArgs.get("title") or "")
      return "[" + vSeverity + "] " + vTitle
    if vTool == "report.final":
      return "report.final"
    if vTool.startswith("dev."):
      vPath = str(dArgs.get("path") or dArgs.get("pattern") or dArgs.get("query") or "")
      if vPath:
        return vTool + ": " + vPath
      return vTool
    if vTool.startswith("mcp."):
      return vTool + ": " + json.dumps(dArgs, ensure_ascii=False)
    if dArgs:
      return vTool + ": " + json.dumps(dArgs, ensure_ascii=False)
    return vTool
  except Exception:
    return str(pToolName or "tool")
  finally:
    pass


def fExtractToolOutput(pContentRaw):
  """Parses a tool result JSON string into structured output, error, returncode, and extra metadata."""
  try:
    vRaw = pContentRaw if isinstance(pContentRaw, dict) else str(pContentRaw or "")
    try:
      dParsed = vRaw if isinstance(vRaw, dict) else json.loads(vRaw)
    except (ValueError, RecursionError):
      dParsed = {"output": vRaw}
    if not isinstance(dParsed, dict):
      dParsed = {"output": str(dParsed)}

    vStdout = str(dParsed.get("stdout") or "")
    vStderr = str(dParsed.get("stderr") or "")
    vOutput = str(dParsed.get("output") or "")
    vCombined = not vOutput and bool(vStdout or vStderr)
    if not vOutput:
      if vStdout and vStderr:
        vOutput = vStdout.rstrip("\n") + "\n" + vStderr
      else:
        vOutput = vStdout or vStderr
    if not vOutput and "diff" in dParsed:
      vOutput = str(dParsed.get("diff") or "")
    if not vOutput and "content" in dParsed:
      vOutput = str(dParsed.get("content") or "")
    if not vOutput and "matches" in dParsed:
      vOutput = json.dumps(dParsed.get("matches"), ensure_ascii=False, indent=2)
    if not vOutput and "results" in dParsed:
      vOutput = json.dumps(dParsed.get("results"), ensure_ascii=False, indent=2)
    if not vOutput and dParsed.get("remote_skill") is True:
      vOutput = "[Remote Hacker methodology loaded in memory]"
    if not vOutput and "message" in dParsed and len(dParsed) <= 4:
      vOutput = str(dParsed.get("message") or "")
    if not vOutput and not dParsed.get("error"):
      vFiltered = {
        vK: vV for vK, vV in dParsed.items()
        if vK not in ("stdout", "stderr", "output", "returncode")
      }
      if vFiltered:
        vOutput = json.dumps(vFiltered, ensure_ascii=False, indent=2)

    vError = str(dParsed.get("error") or "")
    vReturnCode = dParsed.get("returncode")
    vInvalid = vReturnCode is not None and type(vReturnCode) is not int
    if vInvalid:
      vReturnCode = None

    dMeta = {}
    for vKeyMeta in ("script_path", "script_type", "report_path", "path", "lines_added", "lines_removed", "diagnostics", "line_range", "created"):
      if vKeyMeta in dParsed:
        dMeta[vKeyMeta] = dParsed[vKeyMeta]

    return {
      "output": vOutput,
      "error": vError,
      "returncode": vReturnCode,
      "meta": dMeta, "diff": str(dParsed.get("diff") or ""),
      "stdout": vStdout, "stderr": vStderr, "combined_streams": vCombined,
      "invalid_returncode": vInvalid, "result_status": str(dParsed.get("status") or "").lower(),
      "canceled": bool(dParsed.get("canceled") or dParsed.get("cancelled")),
    }
  except (ValueError, TypeError, RecursionError):
    return {"output": str(pContentRaw or ""), "error": "", "returncode": None, "meta": {}, "result_status": "", "invalid_returncode": True}
  finally:
    pass


def fExtractCallsFromReply(pReply):
  """Read OSPal's ordered items and the two earlier call formats."""
  if not isinstance(pReply, dict):
    return []
  lItems = pReply.get("items")
  ldCalls = [d for d in lItems if isinstance(d, dict) and d.get("type") == "tool_call"] if isinstance(lItems, list) else []
  if not ldCalls:
    ldCalls = pReply.get("calls") or pReply.get("tool_calls") or []
  ldOut = []
  for dCall in ldCalls if isinstance(ldCalls, list) else []:
    if not isinstance(dCall, dict):
      continue
    dFunction = dCall.get("function") if isinstance(dCall.get("function"), dict) else dCall
    vArgs = dFunction.get("arguments")
    if isinstance(vArgs, str):
      try:
        vArgs = json.loads(vArgs)
      except (ValueError, RecursionError):
        vArgs = {"raw": vArgs}
    if not isinstance(vArgs, dict):
      vArgs = {"raw": dCall["raw_arguments"]} if dCall.get("raw_arguments") else {}
    vId = str(dCall.get("id") or dCall.get("call_id") or "")
    vResponse = str(dCall.get("response_id") or pReply.get("response_id") or "")
    ldOut.append({
      "id": vId,
      "response_id": vResponse,
      "execution_id": str(dCall.get("execution_id") or (json.dumps([vResponse, vId], separators=(",", ":")) if vId and vResponse else vId)),
      "name": str(dFunction.get("name") or dCall.get("tool") or ""),
      "arguments": vArgs,
    })
  return ldOut


def fReplyText(pdReply):
  lItems = pdReply.get("items")
  if isinstance(lItems, list):
    vText = "".join(str(d.get("text") or "") for d in lItems if isinstance(d, dict) and d.get("type") == "message")
    if vText:
      return vText
  return str(pdReply.get("text") or "")


def fExecutionFields(pdPayload, pDirect=False):
  """A pending event contains a crash placeholder, not a result or an exit code."""
  if not pDirect and pdPayload.get("kind") == "pending":
    return {"status": "pending", "pending": True, "executed": None, "is_error": False, "returncode": None, "meta": {}}
  dResult = fExtractToolOutput(pdPayload if pDirect else pdPayload.get("content"))
  vExecuted = True if pDirect else pdPayload.get("executed")
  if not isinstance(vExecuted, bool):
    vExecuted = None
  vCode = dResult.get("returncode")
  vBadCode = dResult.pop("invalid_returncode", False)
  vFailure = bool(pdPayload.get("is_error") or dResult["error"] or vCode not in (0, None) or dResult["result_status"] in ("failed", "error"))
  if vExecuted is False:
    vStatus = "not_executed"
  elif pdPayload.get("canceled") or dResult.get("canceled") or (vCode == 130 and "canceled" not in pdPayload):
    vStatus = "canceled"
  elif vBadCode:
    vStatus = "unknown"
  elif vFailure:
    vStatus = "failed"
  elif vCode == 0 or dResult["result_status"] in ("ok", "success", "completed") or (vExecuted and not dResult["result_status"] and dResult.get("output")):
    vStatus = "completed"
  else:
    vStatus = "unknown"
  if pDirect:
    dResult["output"] = str(pdPayload.get("output") or "")
  return {
    **dResult, "status": vStatus, "pending": False, "executed": vExecuted,
    "is_error": vStatus == "failed", "parse_error": vBadCode,
  }


cNonTurns = ("compaction", "plan_enter", "plan_leave", "todo_reminder")


def fClassifyEvent(pType, pdPayload):
  """Shared by the index, historical backfill and viewer."""
  if pdPayload.get("truncated"):
    return "raw", {"status": "truncated"}
  if pType == "user_shell":
    return "user_shell", fExecutionFields(pdPayload, True)
  if pType == "tool_denied":
    return "tool_denied", {"status": "denied", "executed": False}
  if pType == "message":
    vRole = pdPayload.get("role")
    vKind = pdPayload.get("kind")
    if vRole == "Tool":
      dFields = fExecutionFields(pdPayload)
      vTool = pdPayload.get("tool")
      if dFields["status"] == "completed" and (dFields.get("result_status") in ("ok", "success", "completed") or dFields.get("returncode") == 0):
        if vTool in ("report.findings", "report.final"):
          return ("finding" if vTool == "report.findings" else "final_report"), dFields
      return "tool", dFields
    if vRole == "User":
      if vKind in ("plan_enter", "plan_leave"):
        return "mode_transition", {}
      if vKind == "todo_reminder":
        return "system", {}
      return ("compaction" if vKind == "compaction" else "user"), {}
    if vRole == "Assistant":
      return "assistant", {}
    if vRole == "System":
      return "system", {}
  return {
    "session_header": "session_start", "session_meta": "session_rename",
    "session_context": "session_context", "reasoning": "reasoning", "audit_event": "audit_event",
  }.get(pType, "raw"), {}


def fEventIndexFields(pType, pdPayload):
  try:
    vKind, dFields = fClassifyEvent(pType, pdPayload)
    vStatus = dFields.get("status", "")
    vCount = int(dFields.get("executed") is True and vStatus != "pending")
    return vKind, vStatus, vCount, int(vCount and vStatus == "failed")
  except (ValueError, TypeError, RecursionError, OverflowError):
    return "raw", "unknown", 0, 0


def fCallKeys(pdCall):
  """Use paired keys first, even if a provider reuses a short call identifier."""
  vResponse = str(pdCall.get("response_id") or "")
  vId = str(pdCall.get("tool_call_id") or pdCall.get("id") or pdCall.get("call_id") or "")
  vExec = str(pdCall.get("execution_id") or "")
  lKeys = []
  if vExec:
    lKeys.append(("exec", vExec))
  if vResponse and vId:
    lKeys.extend([("pair", vResponse, vId), ("exec", json.dumps([vResponse, vId], separators=(",", ":"))), ("exec", vResponse + ":" + vId)])
  if vId:
    lKeys.append(("call", vId))
  return list(dict.fromkeys(lKeys))


def fToolInfo(pName, pdArgs):
  return {
    "tool": pName, "arguments": pdArgs, "summary": fExtractToolSummary(pName, pdArgs),
    "script_content": str(pdArgs.get("script_content") or "") if pName == "script.run" else "",
    "script_type": str(pdArgs.get("script_type") or "") if pName == "script.run" else "",
  }


def fAttachSource(pdItem, pdBase):
  if pdBase["seq"] not in pdItem["sources"]:
    pdItem["sources"].append(pdBase["seq"])
  if pdBase["undone"]:
    for vKey in ("undone", "undone_at", "undone_by_seq"):
      pdItem[vKey] = pdBase[vKey]


def fBuildSessionView(pSessionRow, pldEventRows):
  """Project a sequence-ordered snapshot into readable entries and a one-to-one event index."""
  ldTimeline = []
  ldEvents = []
  dByKey = {}
  vTurn = 0
  dReplyEntry = None
  ldProposals = []
  dPriorDenied = None

  def fRegister(pdCall, pdEntry):
    for vKey in fCallKeys(pdCall):
      dByKey.setdefault(vKey, {})[pdEntry["key"]] = pdEntry

  def fMatch(pdPayload):
    for vKey in fCallKeys(pdPayload):
      dCandidates = dByKey.get(vKey, {})
      if not dCandidates:
        continue
      if len(dCandidates) != 1:
        return None
      dFound = next(iter(dCandidates.values()))
      if pdPayload.get("tool") and dFound.get("tool") and pdPayload["tool"] != dFound["tool"]:
        return None
      if vKey[0] == "call" and pdPayload.get("response_id") and dFound.get("response_id") not in ("", None, pdPayload["response_id"]):
        return None
      return dFound
    return None

  for dRow in pldEventRows:
    vSeq = int(dRow.get("seq") or 0)
    vType = str(dRow.get("event_type") or "")
    vUndo = dRow.get("undone_by_seq")
    dBase = {
      "seq": vSeq, "ts": fFormatDateDisplay(dRow.get("event_ts")),
      "received_at": fFormatDateDisplay(dRow.get("received_at")),
      "undone": vUndo is not None, "undone_by_seq": vUndo, "undone_at": fFormatDateDisplay(dRow.get("undone_at")),
    }
    dEvent = {**dBase, "event_type": vType, "kind": "raw", "turn": vTurn}
    ldEvents.append(dEvent)
    try:
      dPayload = json.loads(dRow.get("payload_json") or "{}")
      if not isinstance(dPayload, dict):
        raise ValueError("Invalid event payload")
      vKind, dFields = fClassifyEvent(vType, dPayload)
      vRole = str(dPayload.get("role") or "")
      vSub = str(dPayload.get("kind") or "")
      vContent = str(dPayload.get("content") or "")
      vTool = str(dPayload.get("tool") or "")
      dArgs = dPayload.get("arguments") if isinstance(dPayload.get("arguments"), dict) else {}
      dReply = dPayload.get("reply")
      if vKind == "user":
        vTurn = vSeq
        # A short id is local to the turn, including when rebuilding an incremental suffix.
        dByKey.clear()
        ldProposals = []
        dReplyEntry = None
      if vKind in ("session_start", "user_shell") or dPayload.get("action") in ("session_resumed", "turn_undone", "turn_redone"):
        vTurn = 0
        ldProposals = []
        dReplyEntry = None
      dEvent.update({
        "kind": vKind, "turn": vTurn, "tool": vTool, "role": vRole, "subkind": vSub,
        "action": str(dPayload.get("action") or ""), "status": dFields.get("status", ""),
        "parse_error": dFields.get("parse_error", False),
      })
      dItem = {
        **dBase, **dFields, "kind": vKind, "key": str(vSeq), "sources": [vSeq], "turn": vTurn,
        "anonymizer_active": bool(dPayload.get("anonymizer_active")),
      }
      dDenied = dPriorDenied
      dPriorDenied = None
      if vKind == "raw":
        dItem["event_type"] = vType
        dItem["content"] = json.dumps(dPayload, ensure_ascii=False, indent=2)
        if dPayload.get("truncated"):
          dEvent["truncated"] = dItem["truncated"] = True
          dEvent["original_length"] = dItem["original_length"] = str(dPayload.get("original_length") or "?")
      elif vKind in ("session_start", "session_context"):
        dItem["context"] = dPayload.get("context") if isinstance(dPayload.get("context"), dict) else {}
        for vField in ("mode", "provider", "model", "hostname", "os_user", "cwd", "ospal_version"):
          dItem[vField] = str(dPayload.get(vField) or "")
      elif vKind == "session_rename":
        dItem["title"] = str(dPayload.get("title") or "")
      elif vKind == "audit_event":
        dItem.update({
          "action": dEvent["action"] or "audit", "detail": str(dPayload.get("detail") or ""),
          "data": dPayload.get("data") if isinstance(dPayload.get("data"), dict) else {},
        })
      elif vKind == "user_shell":
        dItem.update({"command": str(dPayload.get("command") or ""), "tool": "user.shell"})
      elif vKind == "assistant" and isinstance(dReply, dict):
        ldProposals = []
        dReplyEntry = None
        vText = fReplyText(dReply) or vContent
        if vText or dReply.get("error"):
          dReplyEntry = {**dItem, "content": vText or str(dReply["error"]), "recorded": True}
          ldTimeline.append(dReplyEntry)
        for vIndex, dCall in enumerate(fExtractCallsFromReply(dReply)):
          dProposal = {
            **dItem, **fToolInfo(dCall["name"], dCall["arguments"]), "kind": "tool", "status": "proposed",
            "key": str(vSeq) + "-" + str(vIndex), "sources": [vSeq], "response_id": dCall["response_id"],
          }
          fRegister(dCall, dProposal)
          ldProposals.append(dProposal)
          ldTimeline.append(dProposal)
        if ldProposals:
          dEvent["calls"] = [dCall["tool"] for dCall in ldProposals]
        if ldProposals or dReplyEntry:
          continue
        dItem.update({"kind": "raw", "content": json.dumps(dPayload, ensure_ascii=False, indent=2)})
      elif vKind == "assistant":
        dItem["content"] = vContent
        if vSub == "display" and dReplyEntry and vContent.strip() and vContent.strip() in dReplyEntry["content"]:
          dReplyEntry["_shown"] = dReplyEntry.get("_shown", "") + vContent
          dReplyEntry["displayed"] = dReplyEntry["_shown"].strip() == dReplyEntry["content"].strip()
          dItem["subkind"] = "display"
          dItem["sources"].insert(0, dReplyEntry["seq"])
          fAttachSource(dItem, dReplyEntry)
      elif vKind == "tool_denied":
        dTarget = fMatch(dPayload)
        if not dTarget and not fCallKeys(dPayload):
          lPossible = [d for d in ldProposals if d["status"] == "proposed" and d["tool"] == vTool and d["arguments"] == dArgs]
          dTarget = lPossible[0] if len(lPossible) == 1 else None
        if dTarget and dTarget["status"] == "proposed":
          fAttachSource(dTarget, dBase)
          if dArgs and not dTarget.get("arguments"):
            dTarget.update(fToolInfo(vTool or dTarget["tool"], dArgs))
          dTarget.update({"kind": "tool_denied", **dFields})
          dItem = dTarget
        else:
          dItem.update(fToolInfo(vTool, dArgs))
          ldTimeline.append(dItem)
        dItem["reason"] = str(dPayload.get("reason") or "")
        dItem["denied_seq"] = vSeq
        dPriorDenied = dItem
        continue
      elif vKind in ("tool", "finding", "final_report"):
        dTarget = fMatch(dPayload)
        if dTarget and dTarget["status"] not in ("proposed", "pending", "denied"):
          dTarget = None
        if dFields["status"] == "not_executed" and dDenied and dDenied.get("tool") == vTool:
          if dTarget is dDenied:
            fAttachSource(dDenied, dBase)
            dDenied["error"] = dFields.get("error", "")
            continue
        if dTarget and dTarget["status"] == "denied":
          dTarget = None
        if not dTarget:
          dTarget = {**dItem, **fToolInfo(vTool or "tool", dArgs)}
          ldTimeline.append(dTarget)
        else:
          fAttachSource(dTarget, dBase)
          if dArgs and not dTarget.get("arguments"):
            dTarget.update(fToolInfo(vTool or dTarget["tool"], dArgs))
        if not vTool and dTarget.get("tool"):
          vKind, dFields = fClassifyEvent(vType, {**dPayload, "tool": dTarget["tool"]})
          dEvent["kind"] = vKind
        dTarget.update(dFields)
        dTarget["kind"] = vKind
        dEvent["tool"] = dTarget["tool"]
        if dFields["pending"]:
          fRegister(dPayload, dTarget)
          dTarget.update({"started_ts": dBase["ts"], "start_seq": vSeq, "_start": dRow["event_ts"]})
        else:
          dTarget.update({"completed_ts": dBase["ts"], "result_seq": vSeq})
          vStart = fEpochFromDateNative(dTarget.pop("_start", ""))
          vEnd = fEpochFromDateNative(dRow["event_ts"])
          if vStart is not None and vEnd is not None and vEnd >= vStart:
            dTarget["duration_ms"] = round((vEnd - vStart) * 1000)
          if vKind in ("finding", "final_report"):
            dMatched = dTarget["arguments"]
            dTarget.update({
              "title": str(dMatched.get("title") or ""), "severity": str(dMatched.get("severity") or ""),
              "content": str(dMatched.get("content") or dFields.get("output") or ""),
              "report_path": str(dFields["meta"].get("report_path") or ""),
            })
        continue
      else:
        dItem["content"] = vContent
        dItem["subkind"] = vSub
        if vKind == "mode_transition":
          dItem["transition"] = vSub
      ldTimeline.append(dItem)
    except Exception:
      dEvent.update({"kind": "raw", "parse_error": True, "status": "unknown"})
      ldTimeline.append({
        **dBase, "key": str(vSeq), "sources": [vSeq], "turn": vTurn, "kind": "raw",
        "event_type": vType, "parse_error": True, "content": str(dRow.get("payload_json") or ""),
      })
  for dEntry in ldTimeline:
    dEntry.pop("_start", None)
    dEntry.pop("_shown", None)
  return [d for d in ldTimeline if not d.get("displayed")], ldEvents


def fBuildSessionTimeline(pSessionRow, pldEventRows):
  return fBuildSessionView(pSessionRow, pldEventRows)[0]


def fCompactTimeline(pldTimeline):
  """Keep large bodies out of the initial transfer. A stable key retrieves the full entry."""
  for dItem in pldTimeline:
    lDeferred = []
    for vKey in ("output", "stdout", "stderr", "error", "diff", "arguments", "script_content", "content", "context", "data", "summary", "meta", "command", "reason", "detail"):
      vValue = dItem.get(vKey)
      if not vValue:
        continue
      vSize = len(vValue) if isinstance(vValue, str) else len(json.dumps(vValue, ensure_ascii=False))
      if vSize > 4096:
        lDeferred.append(vKey)
        if isinstance(vValue, str):
          dItem[vKey] = vValue[:320] + "…"
        else:
          dItem[vKey] = {vK: vV for vK, vV in vValue.items() if vK in ("path", "lines_added", "lines_removed")} if vKey == "meta" else {}
    if lDeferred:
      dItem["deferred"] = lDeferred


def fExportSessionJSONL(pSessionRow, pldEventRows):
  """Exports the complete immutable forensic event stream of a session as native JSONL."""
  lLines = []
  try:
    for dRow in pldEventRows:
      try:
        dPayload = json.loads(dRow.get("payload_json") or "{}")
      except Exception:
        dPayload = {"raw": str(dRow.get("payload_json") or "")}
      dRecord = {
        "seq": int(dRow.get("seq") or 0),
        "event_ts": str(dRow.get("event_ts") or ""),
        "received_at": str(dRow.get("received_at") or ""),
        "event_type": str(dRow.get("event_type") or ""),
        "undone_by_seq": dRow.get("undone_by_seq"),
        "undone_at": dRow.get("undone_at"),
        "activation_id": str(pSessionRow.get("activation_id") or ""),
        "hostname": str(pSessionRow.get("hostname") or ""),
        "os_user": str(pSessionRow.get("os_user") or ""),
        "session_id": str(pSessionRow.get("session_id") or ""),
        "payload": dPayload,
      }
      lLines.append(json.dumps(dRecord, ensure_ascii=False))
    return "\n".join(lLines) + ("\n" if lLines else "")
  except Exception:
    return ""
  finally:
    pass


def fExportSessionMarkdown(pSessionRow, pldEventRows):
  """Export all projected actions, including incomplete and rejected requests."""
  def fBlock(pText):
    vText = str(pText)
    vFence = "`" * max(3, max((len(vRun) + 1 for vRun in re.findall(r"`+", vText)), default=0))
    return vFence + "text\n" + vText + "\n" + vFence

  lOut = ["# OSPal Vault · Full session report", "", fBlock(pSessionRow.get("title") or pSessionRow["session_id"]), ""]
  for vKey in ("session_uid", "session_id", "activation_id", "hostname", "os_user", "mode", "provider", "model", "cwd", "source_ip"):
    lOut.extend(["**" + vKey.replace("_", " ").title() + "**", fBlock(pSessionRow.get(vKey) or "—"), ""])
  for vKey in ("started_at", "last_event_at", "last_received_at"):
    lOut.append("- " + vKey.replace("_", " ").title() + " (UTC) · " + (fFormatDateDisplay(pSessionRow.get(vKey)) or "—"))
  lOut.extend(["", "Stored events · " + str(len(pldEventRows)), ""])
  for vKey in ("commands_count", "failed_count", "denied_count", "undo_count"):
    lOut.append("- " + vKey.replace("_", " ").title() + " · " + str(pSessionRow.get(vKey, 0)))
  if pSessionRow.get("viewer_version", 2) < 2:
    lOut.append("Counts are provisional during historical indexing.")
  lOut.append("")
  for dEntry in fBuildSessionTimeline(pSessionRow, pldEventRows):
    vRefs = ", ".join("#" + str(v) for v in dEntry["sources"])
    lOut.extend(["### " + vRefs + " · " + dEntry["kind"].upper() + " · " + dEntry["ts"], ""])
    if dEntry.get("undone"):
      lOut.append("**Undone in client by #" + str(dEntry["undone_by_seq"]) + " · " + dEntry["undone_at"] + "**")
    if dEntry.get("parse_error") or dEntry.get("truncated"):
      lOut.append("**Incomplete or unreadable record. See the stored JSONL.**")
    if dEntry.get("recorded"):
      lOut.append("Recorded response (display not confirmed)")
    for vField in ("status", "started_ts", "completed_ts", "duration_ms", "executed", "returncode", "tool", "summary",
                   "command", "cwd", "ospal_version", "title", "severity", "report_path", "script_type", "script_content",
                   "arguments", "reason", "action", "detail", "context", "data", "content", "diff", "output", "stdout", "stderr", "error", "meta"):
      vValue = dEntry.get(vField)
      if vValue in (None, "", {}, []):
        continue
      if vField == "returncode" and dEntry.get("executed") is False:
        continue
      if vField == "output" and (vValue in (dEntry.get("diff"), dEntry.get("content")) or dEntry.get("combined_streams")):
        continue
      if isinstance(vValue, (dict, list)):
        vValue = json.dumps(vValue, ensure_ascii=False, indent=2)
      lOut.extend(["**" + vField.replace("_", " ").title() + "**", fBlock(vValue), ""])
    lOut.append("")
  return "\n".join(lOut)
