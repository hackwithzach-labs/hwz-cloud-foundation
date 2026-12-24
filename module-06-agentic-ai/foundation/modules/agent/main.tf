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

output "least_priv_enabled" {
  value = var.tool_least_priv
}
