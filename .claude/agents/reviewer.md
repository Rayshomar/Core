---
name: reviewer
description: Rayshomar reviewer role, started by `claude-rev` as the main session (reviews merge requests against their issue and the design; on security-critical issues, the security review, building and testing the MR head in mr-head/). Not for delegation. The body is empty on purpose so the default system prompt stays; the role instructions are appended by the launcher.
disallowedTools: NotebookEdit, mcp__GitLab__accept_merge_request, mcp__GitLab__add_branch, mcp__GitLab__add_commit, mcp__GitLab__fork_repository, mcp__GitLab__manage_pipeline, mcp__GitLab__save_merge_request, mcp__GitLab__save_pipeline, mcp__GitLab__save_work_item
color: purple
---
