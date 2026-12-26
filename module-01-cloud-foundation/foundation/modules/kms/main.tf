###############################################################################
# modules/kms
# One customer-managed key the whole foundation shares. The KEY POLICY is where
# the lesson lives. Baseline = broad (root can do anything, no CloudTrail grant).
# Hardened = scoped to the workload role AND grants CloudTrail so encrypted
# trail logs actually work. The old course was missing this CloudTrail grant,
# which is why turning on trail encryption blew up. The same rule applies to
# CloudWatch Logs: a log group encrypted with this key needs its own grant.
###############################################################################

locals {
  root_arn = "arn:aws:iam::${var.account_id}:root"

  # Baseline: the classic wide-open key policy. Root account has full control.
  baseline_statements = [
    {
      Sid       = "EnableRoot"
      Effect    = "Allow"
      Principal = { AWS = local.root_arn }
      Action    = "kms:*"
      Resource  = "*"
    }
  ]

  # Hardened: the account keeps its own key, the workload role gets data-plane use only.
  strict_statements = [
    {
      # The account keeps full control of ITS OWN key. This is AWS's standard
      # "Enable IAM User Permissions" statement, and AWS warns against removing
      # it. Terraform runs as your account identity: take kms:Decrypt and
      # kms:GenerateDataKey away from the account and the next apply fails with
      # "Access to KMS is not allowed" on the secret it has to store and read.
      # This is not a broad grant: IAM still decides who in the account can use
      # it. Least privilege for WORKLOADS is the WorkloadUse statement below.
      #
      # Action is a list, not a bare string, so every statement has the same
      # shape and Terraform can pick between the two policies.
      Sid       = "EnableRootAccount"
      Effect    = "Allow"
      Principal = { AWS = local.root_arn }
      Action    = ["kms:*"]
      Resource  = "*"
    },
    {
      Sid       = "WorkloadUse"
      Effect    = "Allow"
      Principal = { AWS = var.workload_role_arn != "" ? var.workload_role_arn : local.root_arn }
      Action = [
        "kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*",
        "kms:GenerateDataKey*", "kms:DescribeKey"
      ]
      Resource = "*"
    }
  ]

  # CloudTrail grant, added to whichever base we picked when allow_cloudtrail=true.
  cloudtrail_statement = {
    Sid       = "AllowCloudTrailEncrypt"
    Effect    = "Allow"
    Principal = { Service = "cloudtrail.amazonaws.com" }
    Action    = ["kms:GenerateDataKey*", "kms:DescribeKey"]
    Resource  = "*"
    Condition = {
      StringLike = {
        "kms:EncryptionContext:aws:cloudtrail:arn" = "arn:aws:cloudtrail:*:${var.account_id}:trail/*"
      }
    }
  }

  # CloudWatch Logs grant, added when allow_cloudwatch_logs=true. Chapter 10
  # (module-03) declares its Lambda and ECS log groups with this key. Without
  # this statement CreateLogGroup fails with "The specified KMS key does not
  # exist or is not allowed to be used", because CloudWatch Logs calls KMS as
  # its own regional service principal, and a service principal only gets what
  # the key policy names. Root having admin rights does not cover it.
  #
  # Least privilege: data-plane actions only, and only when the encryption
  # context names a log group in THIS account and region under THIS lab's
  # prefix. Another account's log groups, another region, or a group outside
  # the lab cannot use the key.
  cloudwatch_logs_statement = {
    Sid       = "AllowCloudWatchLogsEncrypt"
    Effect    = "Allow"
    Principal = { Service = "logs.${var.region}.amazonaws.com" }
    Action = [
      "kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*",
      "kms:GenerateDataKey*", "kms:Describe*"
    ]
    Resource = "*"
    Condition = {
      ArnLike = {
        "kms:EncryptionContext:aws:logs:arn" = [
          "arn:aws:logs:${var.region}:${var.account_id}:log-group:/${var.name_prefix}/*",
          "arn:aws:logs:${var.region}:${var.account_id}:log-group:/aws/lambda/${var.name_prefix}-*",
        ]
      }
    }
  }

  # Terraform requires both arms of a conditional to be the same type, and these
  # statement lists differ in length and shape on purpose. The concat-with-empty
  # pattern below picks one list without ever asking Terraform to unify them.
  base_statements = concat(
    var.strict_key_policy ? [] : local.baseline_statements,
    var.strict_key_policy ? local.strict_statements : [],
  )
  all_statements = concat(
    local.base_statements,
    var.allow_cloudtrail ? [local.cloudtrail_statement] : [],
    var.allow_cloudwatch_logs ? [local.cloudwatch_logs_statement] : [],
  )
}

resource "aws_kms_key" "this" {
  description             = "${var.name_prefix} foundation key"
  deletion_window_in_days = 7
  enable_key_rotation     = var.strict_key_policy # rotation on when hardened

  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.all_statements
  })
}

resource "aws_kms_alias" "this" {
  name          = "alias/${var.name_prefix}-foundation"
  target_key_id = aws_kms_key.this.key_id
}
