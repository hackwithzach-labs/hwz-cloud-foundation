# -----------------------------------------------------------------------------
# Per-tool least-privilege roles for the agent loop, Module 6 (Pillar 3).
#
# Pillar 2 gave each TOOL its own role. Pillar 3 runs those tools in a LOOP, so
# the blast radius of a shared broad role is worse: one hijacked step can spend
# every permission the whole chain holds. The control is the same, and it
# matters more here.
#
#   tool_least_priv = true   -> each tool assumes its OWN scoped role
#   tool_least_priv = false  -> the whole agent shares one broad role (weak)
# -----------------------------------------------------------------------------

variable "tool_least_priv" {
  type    = bool
  default = false
}

variable "name_prefix" {
  type    = string
  default = "hwz"
}

variable "kill_switch" {
  description = "Which tool to cut off: research, notify or all. Empty means nobody is cut off."
  type        = string
  default     = ""
}

variable "research_table_name" {
  description = "The one DynamoDB table the research tool may read. Leave null to use <name_prefix>-research."
  type        = string
  default     = null
}

variable "ses_sender_identity" {
  description = "The one SES identity (a verified domain or email address) the notify tool may send as. Set it to your own verified identity before you use SES."
  type        = string
  default     = "example.com"
}

locals {
  scoped = var.tool_least_priv ? 1 : 0
  broad  = var.tool_least_priv ? 0 : 1

  account_id     = data.aws_caller_identity.current.account_id
  region         = data.aws_region.current.region
  research_table = coalesce(var.research_table_name, "${var.name_prefix}-research")

  # "One table" means this ARN, not "*". Query on an index needs the index ARN.
  research_table_arns = [
    "arn:aws:dynamodb:${local.region}:${local.account_id}:table/${local.research_table}",
    "arn:aws:dynamodb:${local.region}:${local.account_id}:table/${local.research_table}/index/*",
  ]
  ses_identity_arn = "arn:aws:ses:${local.region}:${local.account_id}:identity/${var.ses_sender_identity}"
}

# The scoped roles name exact resources, so they need this account and region.
data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

# SCOPED: the read-only research tool can read one table, nothing else.
resource "aws_iam_role" "tool_research" {
  count              = local.scoped
  name               = "${var.name_prefix}-agent-tool-research"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

resource "aws_iam_role_policy" "tool_research" {
  count = local.scoped
  name  = "read-only"
  role  = aws_iam_role.tool_research[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["dynamodb:GetItem", "dynamodb:Query"]
      Resource = local.research_table_arns
    }]
  })
}

# SCOPED: the notify tool can only send email through SES, as one sender identity.
resource "aws_iam_role" "tool_notify" {
  count              = local.scoped
  name               = "${var.name_prefix}-agent-tool-notify"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

resource "aws_iam_role_policy" "tool_notify" {
  count = local.scoped
  name  = "ses-send-only"
  role  = aws_iam_role.tool_notify[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["ses:SendEmail"]
      Resource = local.ses_identity_arn
    }]
  })
}

# BROAD (the weak default): one shared role the whole loop runs under. In an
# agent this is the give-it-everything anti-pattern at its most dangerous: the
# loop can chain any of these permissions across steps with no human in the way.
resource "aws_iam_role" "agent_shared_broad" {
  count              = local.broad
  name               = "${var.name_prefix}-agent-shared-broad"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

resource "aws_iam_role_policy" "agent_shared_broad" {
  count = local.broad
  name  = "too-broad"
  role  = aws_iam_role.agent_shared_broad[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["dynamodb:*", "ses:*", "s3:*", "secretsmanager:*", "lambda:*"]
      Resource = "*"
    }]
  })
}

# KILL SWITCH: an explicit deny on the tool's role. IAM checks a deny before any
# allow, so the tool stops for the running loop and for every session after it.
# Pull it with one apply and put it back with the next one. Both are in your code,
# your plan and CloudTrail, so nobody has to remember what was changed at 2 a.m.
locals {
  deny_all = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Sid = "KillSwitch", Effect = "Deny", Action = "*", Resource = "*" }]
  })
}

resource "aws_iam_role_policy" "kill_research" {
  count  = local.scoped == 1 && contains(["research", "all"], var.kill_switch) ? 1 : 0
  name   = "kill-switch"
  role   = aws_iam_role.tool_research[0].id
  policy = local.deny_all
}

resource "aws_iam_role_policy" "kill_notify" {
  count  = local.scoped == 1 && contains(["notify", "all"], var.kill_switch) ? 1 : 0
  name   = "kill-switch"
  role   = aws_iam_role.tool_notify[0].id
  policy = local.deny_all
}

# The weak profile has one role for the whole loop, so you can't stop one tool.
# Any choice here stops them all. That is one more reason to split the roles.
resource "aws_iam_role_policy" "kill_shared" {
  count  = local.broad == 1 && var.kill_switch != "" ? 1 : 0
  name   = "kill-switch"
  role   = aws_iam_role.agent_shared_broad[0].id
  policy = local.deny_all
}

output "least_priv_enabled" {
  value = var.tool_least_priv
}
