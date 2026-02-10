# Admin Portal Architecture

## Next.js Implementation Plan

**Document Version:** 1.0

**Date:** February 2025

**Author:** Abdulsalam S. (munaray)

---

## Table of Contents

1. [Overview](#overview)
2. [Technology Stack](#technology-stack)
3. [Role-Based Access Control (RBAC)](#role-based-access-control-rbac)
4. [Authentication Flow](#authentication-flow)
5. [Project Structure](#project-structure)
6. [Page & Route Architecture](#page--route-architecture)
7. [Component Architecture](#component-architecture)
8. [Permission-Based UI Rendering](#permission-based-ui-rendering)
9. [State Management](#state-management)
10. [Security Considerations](#security-considerations)

---

## Overview

This document outlines the architecture for a secure, scalable admin portal built with Next.js 16 (App Router). The portal serves as the management interface for a mobile application, providing different access levels and capabilities based on user roles.

### Key Objectives

- **Secure Authentication**: JWT-based auth with HTTP-only cookies
- **Granular Permissions**: Role-based access with fine-grained permission controls
- **Scalable Architecture**: Modular design supporting future feature expansion
- **Responsive Design**: Full functionality across desktop and tablet devices
- **Real-time Updates**: Live data synchronization where applicable

---

## Technology Stack

| Layer       | Technology               | Purpose                                         |
| ----------- | ------------------------ | ----------------------------------------------- |
| Framework   | Next.js 16 (App Router)  | Server components, routing, API routes          |
| Styling     | Tailwind CSS + shadcn/ui | Consistent, accessible UI components            |
| State       | Zustand / React Query    | Client state & server state management          |
| Forms       | React Hook Form + Zod    | Form handling with validation                   |
| HTTP Client | Axios / Fetch            | API communication                               |
| Tables      | TanStack Table           | Data tables with sorting, filtering, pagination |
| Charts      | Recharts                 | Analytics and reporting visualizations          |

---

## Role-Based Access Control (RBAC)

### User Roles

The system implements a hierarchical role structure with granular permissions:

| Role                       | Description                | Access Level                              |
| -------------------------- | -------------------------- | ----------------------------------------- |
| **Super Admin**            | Platform owner/operator    | Full system access                        |
| **Admin**                  | Organization administrator | Full org access, user management          |
| **Manager**                | Team/department lead       | Team oversight, reports, limited settings |
| **Virtual Assistant (VA)** | Support staff              | Task execution, limited data access       |
| **Viewer**                 | Read-only access           | Dashboard viewing, reports only           |

### Permission Matrix

```
┌─────────────────────────────┬───────────┬───────┬─────────┬─────┬────────┐
│ Permission                  │ Super     │ Admin │ Manager │ VA  │ Viewer │
│                             │ Admin     │       │         │     │        │
├─────────────────────────────┼───────────┼───────┼─────────┼─────┼────────┤
│ View Dashboard              │    ✓      │   ✓   │    ✓    │  ✓  │   ✓    │
│ View Analytics              │    ✓      │   ✓   │    ✓    │  ✗  │   ✓    │
│ Manage Users                │    ✓      │   ✓   │    ✗    │  ✗  │   ✗    │
│ Create/Edit Users           │    ✓      │   ✓   │    ✗    │  ✗  │   ✗    │
│ Delete Users                │    ✓      │   ✗   │    ✗    │  ✗  │   ✗    │
│ View All Orders             │    ✓      │   ✓   │    ✓    │  ✓  │   ✓    │
│ Process Orders              │    ✓      │   ✓   │    ✓    │  ✓  │   ✗    │
│ Issue Refunds               │    ✓      │   ✓   │    ✓    │  ✗  │   ✗    │
│ View Financial Reports      │    ✓      │   ✓   │    ✓    │  ✗  │   ✗    │
│ Export Data                 │    ✓      │   ✓   │    ✓    │  ✗  │   ✗    │
│ Manage Settings             │    ✓      │   ✓   │    ✗    │  ✗  │   ✗    │
│ System Configuration        │    ✓      │   ✗   │    ✗    │  ✗  │   ✗    │
│ View Audit Logs             │    ✓      │   ✓   │    ✗    │  ✗  │   ✗    │
│ Manage Integrations         │    ✓      │   ✓   │    ✗    │  ✗  │   ✗    │
│ Bulk Operations             │    ✓      │   ✓   │    ✓    │  ✗  │   ✗    │
│ Customer Support Actions    │    ✓      │   ✓   │    ✓    │  ✓  │   ✗    │
│ Assign Tasks to VA          │    ✓      │   ✓   │    ✓    │  ✗  │   ✗    │
│ View Assigned Tasks         │    ✓      │   ✓   │    ✓    │  ✓  │   ✗    │
└─────────────────────────────┴───────────┴───────┴─────────┴─────┴────────┘
```

### Permission Types

```typescript
// types/permissions.ts

export const PERMISSIONS = {
	// Dashboard
	DASHBOARD_VIEW: "dashboard:view",
	ANALYTICS_VIEW: "analytics:view",

	// User Management
	USERS_VIEW: "users:view",
	USERS_CREATE: "users:create",
	USERS_EDIT: "users:edit",
	USERS_DELETE: "users:delete",

	// Orders
	ORDERS_VIEW: "orders:view",
	ORDERS_PROCESS: "orders:process",
	ORDERS_REFUND: "orders:refund",

	// Reports
	REPORTS_VIEW: "reports:view",
	REPORTS_EXPORT: "reports:export",
	REPORTS_FINANCIAL: "reports:financial",

	// Settings
	SETTINGS_VIEW: "settings:view",
	SETTINGS_EDIT: "settings:edit",
	SYSTEM_CONFIG: "system:config",

	// Audit
	AUDIT_VIEW: "audit:view",

	// Tasks
	TASKS_VIEW: "tasks:view",
	TASKS_ASSIGN: "tasks:assign",
	TASKS_EXECUTE: "tasks:execute",

	// Support
	SUPPORT_VIEW: "support:view",
	SUPPORT_RESPOND: "support:respond",
} as const;

export type Permission = (typeof PERMISSIONS)[keyof typeof PERMISSIONS];

export const ROLE_PERMISSIONS: Record<string, Permission[]> = {
	super_admin: Object.values(PERMISSIONS),

	admin: [
		PERMISSIONS.DASHBOARD_VIEW,
		PERMISSIONS.ANALYTICS_VIEW,
		PERMISSIONS.USERS_VIEW,
		PERMISSIONS.USERS_CREATE,
		PERMISSIONS.USERS_EDIT,
		PERMISSIONS.ORDERS_VIEW,
		PERMISSIONS.ORDERS_PROCESS,
		PERMISSIONS.ORDERS_REFUND,
		PERMISSIONS.REPORTS_VIEW,
		PERMISSIONS.REPORTS_EXPORT,
		PERMISSIONS.REPORTS_FINANCIAL,
		PERMISSIONS.SETTINGS_VIEW,
		PERMISSIONS.SETTINGS_EDIT,
		PERMISSIONS.AUDIT_VIEW,
		PERMISSIONS.TASKS_VIEW,
		PERMISSIONS.TASKS_ASSIGN,
		PERMISSIONS.SUPPORT_VIEW,
		PERMISSIONS.SUPPORT_RESPOND,
	],

	manager: [
		PERMISSIONS.DASHBOARD_VIEW,
		PERMISSIONS.ANALYTICS_VIEW,
		PERMISSIONS.ORDERS_VIEW,
		PERMISSIONS.ORDERS_PROCESS,
		PERMISSIONS.ORDERS_REFUND,
		PERMISSIONS.REPORTS_VIEW,
		PERMISSIONS.REPORTS_EXPORT,
		PERMISSIONS.REPORTS_FINANCIAL,
		PERMISSIONS.TASKS_VIEW,
		PERMISSIONS.TASKS_ASSIGN,
		PERMISSIONS.SUPPORT_VIEW,
		PERMISSIONS.SUPPORT_RESPOND,
	],

	va: [
		PERMISSIONS.DASHBOARD_VIEW,
		PERMISSIONS.ORDERS_VIEW,
		PERMISSIONS.ORDERS_PROCESS,
		PERMISSIONS.TASKS_VIEW,
		PERMISSIONS.TASKS_EXECUTE,
		PERMISSIONS.SUPPORT_VIEW,
		PERMISSIONS.SUPPORT_RESPOND,
	],

	viewer: [
		PERMISSIONS.DASHBOARD_VIEW,
		PERMISSIONS.ANALYTICS_VIEW,
		PERMISSIONS.ORDERS_VIEW,
		PERMISSIONS.REPORTS_VIEW,
	],
};
```

---

## Authentication Flow

### Login Flow Diagram

```
┌──────────────┐     ┌──────────────┐     ┌──────────────┐     ┌──────────────┐
│              │     │              │     │              │     │              │
│  Login Page  │────▶│  Submit      │────▶│  FastAPI     │────▶│  Validate    │
│              │     │  Credentials │     │  /auth/login │     │  Credentials │
│              │     │              │     │              │     │              │
└──────────────┘     └──────────────┘     └──────────────┘     └──────┬───────┘
                                                                       │
                     ┌─────────────────────────────────────────────────┘
                     │
                     ▼
              ┌──────────────┐     ┌──────────────┐     ┌──────────────┐
              │              │     │              │     │              │
              │  Generate    │────▶│  Set HTTP-   │────▶│  Redirect to │
              │  JWT Tokens  │     │  Only Cookie │     │  Dashboard   │
              │              │     │              │     │              │
              └──────────────┘     └──────────────┘     └──────────────┘
```

### Token Management

```typescript
// lib/auth.ts

interface TokenPayload {
	sub: string; // User ID
	email: string;
	role: string;
	permissions: string[];
	iat: number;
	exp: number;
}

// Tokens
// - Access Token: 15 minutes expiry, stored in memory
// - Refresh Token: 7 days expiry, HTTP-only cookie

// Token refresh happens automatically via middleware
// when access token expires
```

### Session Validation Middleware

```typescript
// middleware.ts

import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";

const publicPaths = ["/login", "/forgot-password", "/reset-password"];
const roleBasedPaths: Record<string, string[]> = {
	"/admin/users": ["super_admin", "admin"],
	"/admin/settings": ["super_admin", "admin"],
	"/admin/system": ["super_admin"],
	"/admin/audit": ["super_admin", "admin"],
};

export async function middleware(request: NextRequest) {
	const { pathname } = request.nextUrl;

	// Allow public paths
	if (publicPaths.some((path) => pathname.startsWith(path))) {
		return NextResponse.next();
	}

	// Check for auth token
	const token = request.cookies.get("access_token")?.value;

	if (!token) {
		return NextResponse.redirect(new URL("/login", request.url));
	}

	// Validate token and check role-based access
	try {
		const payload = await verifyToken(token);

		// Check role-based path access
		for (const [path, allowedRoles] of Object.entries(roleBasedPaths)) {
			if (
				pathname.startsWith(path) &&
				!allowedRoles.includes(payload.role)
			) {
				return NextResponse.redirect(
					new URL("/unauthorized", request.url),
				);
			}
		}

		return NextResponse.next();
	} catch {
		return NextResponse.redirect(new URL("/login", request.url));
	}
}

export const config = {
	matcher: ["/admin/:path*", "/dashboard/:path*"],
};
```

---

## Project Structure

```
src/
├── app/                          # Next.js App Router
│   ├── (auth)/                   # Auth group (no layout)
│   │   ├── login/
│   │   │   └── page.tsx
│   │   ├── forgot-password/
│   │   │   └── page.tsx
│   │   └── reset-password/
│   │       └── page.tsx
│   │
│   ├── (dashboard)/              # Dashboard group (shared layout)
│   │   ├── layout.tsx            # Sidebar + Header layout
│   │   ├── page.tsx              # Dashboard home
│   │   │
│   │   ├── analytics/
│   │   │   └── page.tsx
│   │   │
│   │   ├── users/
│   │   │   ├── page.tsx          # User list
│   │   │   ├── [id]/
│   │   │   │   └── page.tsx      # User detail
│   │   │   └── create/
│   │   │       └── page.tsx      # Create user
│   │   │
│   │   ├── orders/
│   │   │   ├── page.tsx
│   │   │   └── [id]/
│   │   │       └── page.tsx
│   │   │
│   │   ├── tasks/
│   │   │   ├── page.tsx
│   │   │   └── [id]/
│   │   │       └── page.tsx
│   │   │
│   │   ├── support/
│   │   │   ├── page.tsx
│   │   │   └── [id]/
│   │   │       └── page.tsx
│   │   │
│   │   ├── reports/
│   │   │   ├── page.tsx
│   │   │   ├── financial/
│   │   │   │   └── page.tsx
│   │   │   └── export/
│   │   │       └── page.tsx
│   │   │
│   │   ├── settings/
│   │   │   ├── page.tsx
│   │   │   ├── profile/
│   │   │   │   └── page.tsx
│   │   │   └── security/
│   │   │       └── page.tsx
│   │   │
│   │   ├── audit/
│   │   │   └── page.tsx
│   │   │
│   │   └── system/               # Super Admin only
│   │       └── page.tsx
│   │
│   ├── api/                      # API routes (if needed)
│   │   └── auth/
│   │       └── [...nextauth]/
│   │           └── route.ts
│   │
│   ├── unauthorized/
│   │   └── page.tsx
│   │
│   ├── layout.tsx                # Root layout
│   ├── globals.css
│   └── providers.tsx             # Context providers
│
├── components/
│   ├── ui/                       # shadcn/ui components
│   │   ├── button.tsx
│   │   ├── input.tsx
│   │   ├── table.tsx
│   │   ├── dialog.tsx
│   │   ├── dropdown-menu.tsx
│   │   └── ...
│   │
│   ├── layout/
│   │   ├── sidebar.tsx
│   │   ├── header.tsx
│   │   ├── nav-item.tsx
│   │   └── user-menu.tsx
│   │
│   ├── auth/
│   │   ├── login-form.tsx
│   │   ├── forgot-password-form.tsx
│   │   └── permission-gate.tsx   # RBAC component
│   │
│   ├── dashboard/
│   │   ├── stats-cards.tsx
│   │   ├── recent-orders.tsx
│   │   └── activity-feed.tsx
│   │
│   ├── users/
│   │   ├── user-table.tsx
│   │   ├── user-form.tsx
│   │   └── role-badge.tsx
│   │
│   ├── orders/
│   │   ├── order-table.tsx
│   │   ├── order-details.tsx
│   │   └── order-actions.tsx
│   │
│   ├── tasks/
│   │   ├── task-list.tsx
│   │   ├── task-card.tsx
│   │   └── task-assignment.tsx
│   │
│   └── shared/
│       ├── data-table.tsx
│       ├── page-header.tsx
│       ├── loading-spinner.tsx
│       ├── empty-state.tsx
│       └── confirm-dialog.tsx
│
├── hooks/
│   ├── use-auth.ts
│   ├── use-permissions.ts
│   ├── use-users.ts
│   ├── use-orders.ts
│   └── use-debounce.ts
│
├── lib/
│   ├── api-client.ts             # Axios instance
│   ├── auth.ts                   # Auth utilities
│   ├── utils.ts                  # General utilities
│   └── validations/
│       ├── user.ts
│       └── order.ts
│
├── stores/
│   ├── auth-store.ts
│   └── ui-store.ts
│
├── types/
│   ├── user.ts
│   ├── order.ts
│   ├── task.ts
│   ├── permissions.ts
│   └── api.ts
│
└── constants/
    ├── routes.ts
    ├── permissions.ts
    └── config.ts
```

---

## Page & Route Architecture

### Route Access by Role

| Route                | Super Admin | Admin | Manager | VA  | Viewer |
| -------------------- | ----------- | ----- | ------- | --- | ------ |
| `/` (Dashboard)      | ✓           | ✓     | ✓       | ✓   | ✓      |
| `/analytics`         | ✓           | ✓     | ✓       | ✗   | ✓      |
| `/users`             | ✓           | ✓     | ✗       | ✗   | ✗      |
| `/users/create`      | ✓           | ✓     | ✗       | ✗   | ✗      |
| `/orders`            | ✓           | ✓     | ✓       | ✓   | ✓      |
| `/tasks`             | ✓           | ✓     | ✓       | ✓   | ✗      |
| `/support`           | ✓           | ✓     | ✓       | ✓   | ✗      |
| `/reports`           | ✓           | ✓     | ✓       | ✗   | ✓      |
| `/reports/financial` | ✓           | ✓     | ✓       | ✗   | ✗      |
| `/settings`          | ✓           | ✓     | ✗       | ✗   | ✗      |
| `/audit`             | ✓           | ✓     | ✗       | ✗   | ✗      |
| `/system`            | ✓           | ✗     | ✗       | ✗   | ✗      |

---

## Component Architecture

### Permission Gate Component

```typescript
// components/auth/permission-gate.tsx

'use client';

import { usePermissions } from '@/hooks/use-permissions';
import type { Permission } from '@/types/permissions';

interface PermissionGateProps {
  children: React.ReactNode;
  permissions: Permission | Permission[];
  fallback?: React.ReactNode;
  requireAll?: boolean;  // true = AND, false = OR
}

export function PermissionGate({
  children,
  permissions,
  fallback = null,
  requireAll = false,
}: PermissionGateProps) {
  const { hasPermission, hasAllPermissions, hasAnyPermission } = usePermissions();

  const permissionArray = Array.isArray(permissions) ? permissions : [permissions];

  const hasAccess = requireAll
    ? hasAllPermissions(permissionArray)
    : hasAnyPermission(permissionArray);

  if (!hasAccess) {
    return <>{fallback}</>;
  }

  return <>{children}</>;
}

// Usage Example:
// <PermissionGate permissions={PERMISSIONS.USERS_DELETE}>
//   <DeleteButton onClick={handleDelete} />
// </PermissionGate>
```

### Role-Aware Navigation

```typescript
// components/layout/sidebar.tsx

'use client';

import { usePermissions } from '@/hooks/use-permissions';
import { PERMISSIONS } from '@/types/permissions';
import { NavItem } from './nav-item';
import {
  LayoutDashboard,
  Users,
  ShoppingCart,
  ListTodo,
  HeadphonesIcon,
  BarChart3,
  Settings,
  Shield,
  FileText,
} from 'lucide-react';

const navigationItems = [
  {
    label: 'Dashboard',
    href: '/',
    icon: LayoutDashboard,
    permissions: [PERMISSIONS.DASHBOARD_VIEW],
  },
  {
    label: 'Analytics',
    href: '/analytics',
    icon: BarChart3,
    permissions: [PERMISSIONS.ANALYTICS_VIEW],
  },
  {
    label: 'Users',
    href: '/users',
    icon: Users,
    permissions: [PERMISSIONS.USERS_VIEW],
  },
  {
    label: 'Orders',
    href: '/orders',
    icon: ShoppingCart,
    permissions: [PERMISSIONS.ORDERS_VIEW],
  },
  {
    label: 'Tasks',
    href: '/tasks',
    icon: ListTodo,
    permissions: [PERMISSIONS.TASKS_VIEW],
  },
  {
    label: 'Support',
    href: '/support',
    icon: HeadphonesIcon,
    permissions: [PERMISSIONS.SUPPORT_VIEW],
  },
  {
    label: 'Reports',
    href: '/reports',
    icon: FileText,
    permissions: [PERMISSIONS.REPORTS_VIEW],
  },
  {
    label: 'Settings',
    href: '/settings',
    icon: Settings,
    permissions: [PERMISSIONS.SETTINGS_VIEW],
  },
  {
    label: 'Audit Logs',
    href: '/audit',
    icon: Shield,
    permissions: [PERMISSIONS.AUDIT_VIEW],
  },
];

export function Sidebar() {
  const { hasAnyPermission } = usePermissions();

  const visibleItems = navigationItems.filter(item =>
    hasAnyPermission(item.permissions)
  );

  return (
    <aside className="w-64 border-r bg-background">
      <nav className="space-y-1 p-4">
        {visibleItems.map(item => (
          <NavItem key={item.href} {...item} />
        ))}
      </nav>
    </aside>
  );
}
```

---

## Permission-Based UI Rendering

### Conditional Action Buttons

```typescript
// components/orders/order-actions.tsx

'use client';

import { PermissionGate } from '@/components/auth/permission-gate';
import { PERMISSIONS } from '@/types/permissions';
import { Button } from '@/components/ui/button';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { MoreHorizontal, Eye, Edit, RefreshCcw, Trash } from 'lucide-react';

interface OrderActionsProps {
  orderId: string;
  onView: () => void;
  onProcess: () => void;
  onRefund: () => void;
}

export function OrderActions({ orderId, onView, onProcess, onRefund }: OrderActionsProps) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon">
          <MoreHorizontal className="h-4 w-4" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        {/* Everyone with ORDERS_VIEW can see details */}
        <DropdownMenuItem onClick={onView}>
          <Eye className="mr-2 h-4 w-4" />
          View Details
        </DropdownMenuItem>

        {/* Only those with ORDERS_PROCESS can process */}
        <PermissionGate permissions={PERMISSIONS.ORDERS_PROCESS}>
          <DropdownMenuItem onClick={onProcess}>
            <Edit className="mr-2 h-4 w-4" />
            Process Order
          </DropdownMenuItem>
        </PermissionGate>

        {/* Only those with ORDERS_REFUND can refund */}
        <PermissionGate permissions={PERMISSIONS.ORDERS_REFUND}>
          <DropdownMenuItem onClick={onRefund}>
            <RefreshCcw className="mr-2 h-4 w-4" />
            Issue Refund
          </DropdownMenuItem>
        </PermissionGate>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
```

### Role-Based Dashboard Widgets

```typescript
// app/(dashboard)/page.tsx

import { PermissionGate } from '@/components/auth/permission-gate';
import { PERMISSIONS } from '@/types/permissions';
import { StatsCards } from '@/components/dashboard/stats-cards';
import { RecentOrders } from '@/components/dashboard/recent-orders';
import { ActivityFeed } from '@/components/dashboard/activity-feed';
import { RevenueChart } from '@/components/dashboard/revenue-chart';
import { TaskQueue } from '@/components/dashboard/task-queue';

export default function DashboardPage() {
  return (
    <div className="space-y-6">
      <h1 className="text-3xl font-bold">Dashboard</h1>

      {/* Stats visible to all */}
      <StatsCards />

      <div className="grid gap-6 md:grid-cols-2">
        {/* Revenue chart - only for those with analytics access */}
        <PermissionGate permissions={PERMISSIONS.ANALYTICS_VIEW}>
          <RevenueChart />
        </PermissionGate>

        {/* Recent orders - visible to all with order view */}
        <PermissionGate permissions={PERMISSIONS.ORDERS_VIEW}>
          <RecentOrders />
        </PermissionGate>

        {/* Task queue - for VAs and above */}
        <PermissionGate permissions={PERMISSIONS.TASKS_VIEW}>
          <TaskQueue />
        </PermissionGate>

        {/* Activity feed - admins only */}
        <PermissionGate permissions={PERMISSIONS.AUDIT_VIEW}>
          <ActivityFeed />
        </PermissionGate>
      </div>
    </div>
  );
}
```

---

## State Management

### Auth Store

```typescript
// stores/auth-store.ts

import { create } from "zustand";
import { persist } from "zustand/middleware";
import type { User, Permission } from "@/types";

interface AuthState {
	user: User | null;
	permissions: Permission[];
	isAuthenticated: boolean;
	isLoading: boolean;

	// Actions
	setUser: (user: User, permissions: Permission[]) => void;
	logout: () => void;
	setLoading: (loading: boolean) => void;
}

export const useAuthStore = create<AuthState>()(
	persist(
		(set) => ({
			user: null,
			permissions: [],
			isAuthenticated: false,
			isLoading: true,

			setUser: (user, permissions) =>
				set({
					user,
					permissions,
					isAuthenticated: true,
					isLoading: false,
				}),

			logout: () =>
				set({
					user: null,
					permissions: [],
					isAuthenticated: false,
					isLoading: false,
				}),

			setLoading: (loading) => set({ isLoading: loading }),
		}),
		{
			name: "auth-storage",
			partialize: (state) => ({
				user: state.user,
				isAuthenticated: state.isAuthenticated,
			}),
		},
	),
);
```

### Permissions Hook

```typescript
// hooks/use-permissions.ts

import { useAuthStore } from "@/stores/auth-store";
import type { Permission } from "@/types/permissions";

export function usePermissions() {
	const permissions = useAuthStore((state) => state.permissions);
	const user = useAuthStore((state) => state.user);

	const hasPermission = (permission: Permission): boolean => {
		return permissions.includes(permission);
	};

	const hasAllPermissions = (perms: Permission[]): boolean => {
		return perms.every((p) => permissions.includes(p));
	};

	const hasAnyPermission = (perms: Permission[]): boolean => {
		return perms.some((p) => permissions.includes(p));
	};

	const hasRole = (role: string): boolean => {
		return user?.role === role;
	};

	const hasAnyRole = (roles: string[]): boolean => {
		return roles.includes(user?.role ?? "");
	};

	return {
		permissions,
		hasPermission,
		hasAllPermissions,
		hasAnyPermission,
		hasRole,
		hasAnyRole,
	};
}
```

---

## Security Considerations

### Client-Side Security

1. **Token Storage**: Access tokens stored in memory only (not localStorage)
2. **HTTP-Only Cookies**: Refresh tokens in HTTP-only, secure, SameSite cookies
3. **CSRF Protection**: Implemented via SameSite cookies and CSRF tokens
4. **Permission Checks**: All sensitive UI elements wrapped in PermissionGate

### Server-Side Security

1. **Middleware Validation**: Every protected route validates JWT
2. **Role Verification**: Server-side role checks before data access
3. **API Validation**: All requests validated against user permissions
4. **Audit Logging**: All sensitive actions logged with user ID and timestamp

### Best Practices

- Never trust client-side permission checks alone
- Always validate permissions on the API
- Use TypeScript for type-safe permission handling
- Regular token rotation (access: 15min, refresh: 7days)
- Implement rate limiting on auth endpoints
- Log all authentication attempts

---

## Summary

This architecture provides:

- **Scalable Role System**: 5 predefined roles with granular permissions
- **Type-Safe Permissions**: Full TypeScript support for permission handling
- **Flexible UI Control**: PermissionGate component for conditional rendering
- **Secure Authentication**: JWT with HTTP-only cookie refresh tokens
- **Clean Codebase**: Organized project structure following Next.js 16 best practices

The system is designed to easily accommodate new roles and permissions as the application grows.

---

**Document End**
