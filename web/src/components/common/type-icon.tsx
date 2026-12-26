import {
  Box,
  Cloud,
  Database,
  FileKey,
  Globe,
  HardDrive,
  KeyRound,
  Lock,
  Network,
  Server,
  Shield,
  Terminal,
  User,
  Users,
  Zap,
  type LucideIcon,
} from "lucide-react";

// Icons by resource type prefix; anything else is a box.
const icons: [string, LucideIcon][] = [
  ["iam_role", Shield],
  ["iam_user", User],
  ["iam_group", Users],
  ["iam_policy", FileKey],
  ["iam_access_key", KeyRound],
  ["iam", Shield],
  ["s3", HardDrive],
  ["ec2_instance", Server],
  ["ec2_security_group", Lock],
  ["ec2", Server],
  ["vpc", Network],
  ["lambda", Zap],
  ["rds", Database],
  ["dynamodb", Database],
  ["kms", KeyRound],
  ["secretsmanager", Lock],
  ["ssm", Terminal],
  ["route53", Globe],
  ["cloudtrail", Cloud],
];

export function TypeIcon({ type, className }: { type: string; className?: string }) {
  const t = type.replace(/^no_rule:/, "");
  const Icon = icons.find(([p]) => t.startsWith(p))?.[1] ?? Box;
  return <Icon className={className ?? "size-4 text-muted-foreground"} aria-hidden />;
}
