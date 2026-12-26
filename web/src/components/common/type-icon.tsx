// Resource type icons, from lucide-react (ISC license). Generic shapes, not
// AWS service icons.
import { createElement } from "react";
import {
  Activity,
  Bell,
  Box,
  Boxes,
  Cloud,
  Container,
  Cpu,
  Database,
  FileKey,
  FileText,
  Fingerprint,
  Globe,
  HardDrive,
  KeyRound,
  Layers,
  Lock,
  Network,
  Route,
  ScrollText,
  Server,
  Shield,
  ShieldCheck,
  Smartphone,
  SquareTerminal,
  Users,
  User,
  Waypoints,
  Workflow,
  Zap,
  CircleDashed,
  type LucideIcon,
} from "lucide-react";

// Matched in order, by prefix of the entity type (no_rule:<service>:… types
// match by service).
const icons: [string, LucideIcon][] = [
  ["iam_role", Shield],
  ["iam_user", User],
  ["iam_group", Users],
  ["iam_policy", FileKey],
  ["iam_access_key", KeyRound],
  ["iam_mfa", Smartphone],
  ["iam_instance_profile", ShieldCheck],
  ["iam", Shield],
  ["s3", HardDrive],
  ["ec2_instance", Server],
  ["ec2_security_group", Lock],
  ["ec2_vpc", Network],
  ["ec2_subnet", Network],
  ["ec2_route", Route],
  ["ec2_snapshot", Layers],
  ["ec2_volume", Database],
  ["ec2_key_pair", Fingerprint],
  ["ec2", Cpu],
  ["vpc", Network],
  ["lambda", Zap],
  ["cloudtrail", ScrollText],
  ["kms", KeyRound],
  ["ecr", Container],
  ["ecs", Boxes],
  ["eks", Boxes],
  ["ssm", SquareTerminal],
  ["states", Workflow],
  ["step", Workflow],
  ["sfn", Workflow],
  ["rds", Database],
  ["dynamodb", Database],
  ["secretsmanager", Lock],
  ["route53", Globe],
  ["sns", Bell],
  ["sqs", Waypoints],
  ["events", Activity],
  ["logs", FileText],
  ["cloudwatch", Activity],
  ["cloudformation", Layers],
  ["sso", Users],
  ["organizations", Cloud],
  ["no_rule", CircleDashed],
];

export function typeIcon(type: string): LucideIcon {
  const t = type.replace(/^no_rule:/, "");
  return icons.find(([p]) => t.startsWith(p))?.[1] ?? Box;
}

export function TypeIcon({ type, className }: { type: string; className?: string }) {
  return createElement(typeIcon(type), { className: className ?? "size-4 shrink-0 text-muted-foreground", "aria-hidden": true });
}
