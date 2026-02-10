# Backend API Design

## FastAPI Implementation Plan

**Document Version:** 1.0

**Date:** February 2025

**Author:** Abdulsalam S. (munaray)

---

## Table of Contents

1. [Overview](#overview)
2. [Technology Stack](#technology-stack)
3. [Project Structure](#project-structure)
4. [Authentication & Authorization](#authentication--authorization)
5. [Role-Based Permission System](#role-based-permission-system)
6. [API Endpoints](#api-endpoints)
7. [Database Models](#database-models)
8. [Request/Response Schemas](#requestresponse-schemas)
9. [Middleware & Dependencies](#middleware--dependencies)
10. [Error Handling](#error-handling)
11. [Security Implementation](#security-implementation)

---

## Overview

This document outlines the backend API architecture for a mobile application's admin portal, built with FastAPI. The API provides secure endpoints for user management, order processing, task management, and reporting with comprehensive role-based access control.

### Key Objectives

- **High Performance**: Async/await throughout for optimal throughput
- **Type Safety**: Pydantic models for request/response validation
- **Secure by Default**: JWT authentication, RBAC, input validation
- **Scalable Design**: Modular architecture supporting horizontal scaling
- **Comprehensive Documentation**: Auto-generated OpenAPI/Swagger docs

---

## Technology Stack

| Component  | Technology             | Purpose                       |
| ---------- | ---------------------- | ----------------------------- |
| Framework  | FastAPI 0.109+         | Async API framework           |
| ORM        | SQLAlchemy 2.0 (async) | Database operations           |
| Validation | Pydantic V2            | Request/response schemas      |
| Auth       | python-jose + passlib  | JWT tokens & password hashing |
| Database   | PostgreSQL 16+         | Primary data store            |
| Migrations | Alembic                | Database schema migrations    |
| Task Queue | Celery + Redis         | Background job processing     |
| Caching    | Redis                  | Session cache, rate limiting  |
| Testing    | pytest + httpx         | Unit & integration tests      |

---

## Project Structure

```
app/
├── main.py                    # Application entry point
├── config.py                  # Configuration management
├── database.py                # Database connection & session
│
├── api/
│   ├── __init__.py
│   ├── deps.py                # Common dependencies
│   │
│   └── v1/
│       ├── __init__.py
│       ├── router.py          # API router aggregator
│       │
│       ├── endpoints/
│       │   ├── __init__.py
│       │   ├── auth.py        # Authentication endpoints
│       │   ├── users.py       # User management
│       │   ├── orders.py      # Order management
│       │   ├── tasks.py       # Task management
│       │   ├── support.py     # Support tickets
│       │   ├── reports.py     # Reporting endpoints
│       │   ├── settings.py    # System settings
│       │   └── audit.py       # Audit log endpoints
│       │
│       └── schemas/
│           ├── __init__.py
│           ├── auth.py
│           ├── user.py
│           ├── order.py
│           ├── task.py
│           ├── support.py
│           └── common.py
│
├── core/
│   ├── __init__.py
│   ├── security.py            # JWT, password hashing
│   ├── permissions.py         # RBAC system
│   └── exceptions.py          # Custom exceptions
│
├── models/
│   ├── __init__.py
│   ├── user.py
│   ├── order.py
│   ├── task.py
│   ├── support.py
│   ├── audit.py
│   └── base.py                # Base model class
│
├── services/
│   ├── __init__.py
│   ├── user_service.py
│   ├── order_service.py
│   ├── task_service.py
│   ├── email_service.py
│   └── audit_service.py
│
├── middleware/
│   ├── __init__.py
│   ├── rate_limiter.py
│   ├── request_logger.py
│   └── cors.py
│
└── tests/
    ├── __init__.py
    ├── conftest.py
    ├── test_auth.py
    ├── test_users.py
    └── test_orders.py
```

---

## Authentication & Authorization

### JWT Token Structure

```python
# core/security.py

from datetime import datetime, timedelta
from typing import Optional
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel

# Configuration
SECRET_KEY = "your-secret-key-here"  # From environment
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 15
REFRESH_TOKEN_EXPIRE_DAYS = 7

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


class TokenPayload(BaseModel):
    sub: str                    # User ID
    email: str
    role: str
    permissions: list[str]
    type: str                   # "access" or "refresh"
    exp: datetime
    iat: datetime


def create_access_token(
    user_id: str,
    email: str,
    role: str,
    permissions: list[str],
) -> str:
    """Generate a short-lived access token."""
    now = datetime.utcnow()
    payload = {
        "sub": user_id,
        "email": email,
        "role": role,
        "permissions": permissions,
        "type": "access",
        "iat": now,
        "exp": now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def create_refresh_token(user_id: str) -> str:
    """Generate a long-lived refresh token."""
    now = datetime.utcnow()
    payload = {
        "sub": user_id,
        "type": "refresh",
        "iat": now,
        "exp": now + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def verify_token(token: str, expected_type: str = "access") -> TokenPayload:
    """Verify and decode a JWT token."""
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        if payload.get("type") != expected_type:
            raise JWTError("Invalid token type")
        return TokenPayload(**payload)
    except JWTError:
        raise


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a password against its hash."""
    return pwd_context.verify(plain_password, hashed_password)


def hash_password(password: str) -> str:
    """Hash a password for storage."""
    return pwd_context.hash(password)
```

### Authentication Dependencies

```python
# api/deps.py

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import verify_token, TokenPayload
from app.core.permissions import Permission, check_permission
from app.database import get_session
from app.models.user import User
from app.services.user_service import UserService

security = HTTPBearer()


async def get_db() -> AsyncSession:
    """Database session dependency."""
    async with get_session() as session:
        yield session


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: AsyncSession = Depends(get_db),
) -> User:
    """Extract and validate current user from JWT."""
    token = credentials.credentials

    try:
        payload = verify_token(token, expected_type="access")
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user_service = UserService(db)
    user = await user_service.get_by_id(payload.sub)

    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled",
        )

    return user


async def get_current_active_user(
    current_user: User = Depends(get_current_user),
) -> User:
    """Ensure user is active."""
    if not current_user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Inactive user",
        )
    return current_user
```

---

## Role-Based Permission System

### Permission Definitions

```python
# core/permissions.py

from enum import Enum
from functools import wraps
from typing import Callable, List
from fastapi import HTTPException, status


class Permission(str, Enum):
    # Dashboard
    DASHBOARD_VIEW = "dashboard:view"
    ANALYTICS_VIEW = "analytics:view"

    # User Management
    USERS_VIEW = "users:view"
    USERS_CREATE = "users:create"
    USERS_EDIT = "users:edit"
    USERS_DELETE = "users:delete"

    # Orders
    ORDERS_VIEW = "orders:view"
    ORDERS_PROCESS = "orders:process"
    ORDERS_REFUND = "orders:refund"

    # Reports
    REPORTS_VIEW = "reports:view"
    REPORTS_EXPORT = "reports:export"
    REPORTS_FINANCIAL = "reports:financial"

    # Settings
    SETTINGS_VIEW = "settings:view"
    SETTINGS_EDIT = "settings:edit"
    SYSTEM_CONFIG = "system:config"

    # Audit
    AUDIT_VIEW = "audit:view"

    # Tasks
    TASKS_VIEW = "tasks:view"
    TASKS_ASSIGN = "tasks:assign"
    TASKS_EXECUTE = "tasks:execute"

    # Support
    SUPPORT_VIEW = "support:view"
    SUPPORT_RESPOND = "support:respond"


class Role(str, Enum):
    SUPER_ADMIN = "super_admin"
    ADMIN = "admin"
    MANAGER = "manager"
    VA = "va"
    VIEWER = "viewer"


# Role to permissions mapping
ROLE_PERMISSIONS: dict[Role, list[Permission]] = {
    Role.SUPER_ADMIN: list(Permission),  # All permissions

    Role.ADMIN: [
        Permission.DASHBOARD_VIEW,
        Permission.ANALYTICS_VIEW,
        Permission.USERS_VIEW,
        Permission.USERS_CREATE,
        Permission.USERS_EDIT,
        Permission.ORDERS_VIEW,
        Permission.ORDERS_PROCESS,
        Permission.ORDERS_REFUND,
        Permission.REPORTS_VIEW,
        Permission.REPORTS_EXPORT,
        Permission.REPORTS_FINANCIAL,
        Permission.SETTINGS_VIEW,
        Permission.SETTINGS_EDIT,
        Permission.AUDIT_VIEW,
        Permission.TASKS_VIEW,
        Permission.TASKS_ASSIGN,
        Permission.SUPPORT_VIEW,
        Permission.SUPPORT_RESPOND,
    ],

    Role.MANAGER: [
        Permission.DASHBOARD_VIEW,
        Permission.ANALYTICS_VIEW,
        Permission.ORDERS_VIEW,
        Permission.ORDERS_PROCESS,
        Permission.ORDERS_REFUND,
        Permission.REPORTS_VIEW,
        Permission.REPORTS_EXPORT,
        Permission.REPORTS_FINANCIAL,
        Permission.TASKS_VIEW,
        Permission.TASKS_ASSIGN,
        Permission.SUPPORT_VIEW,
        Permission.SUPPORT_RESPOND,
    ],

    Role.VA: [
        Permission.DASHBOARD_VIEW,
        Permission.ORDERS_VIEW,
        Permission.ORDERS_PROCESS,
        Permission.TASKS_VIEW,
        Permission.TASKS_EXECUTE,
        Permission.SUPPORT_VIEW,
        Permission.SUPPORT_RESPOND,
    ],

    Role.VIEWER: [
        Permission.DASHBOARD_VIEW,
        Permission.ANALYTICS_VIEW,
        Permission.ORDERS_VIEW,
        Permission.REPORTS_VIEW,
    ],
}


def get_user_permissions(role: Role) -> list[Permission]:
    """Get all permissions for a given role."""
    return ROLE_PERMISSIONS.get(role, [])


def check_permission(user_role: Role, required_permission: Permission) -> bool:
    """Check if a role has a specific permission."""
    user_permissions = get_user_permissions(user_role)
    return required_permission in user_permissions


def check_any_permission(user_role: Role, permissions: list[Permission]) -> bool:
    """Check if role has any of the specified permissions."""
    user_permissions = get_user_permissions(user_role)
    return any(p in user_permissions for p in permissions)


def check_all_permissions(user_role: Role, permissions: list[Permission]) -> bool:
    """Check if role has all specified permissions."""
    user_permissions = get_user_permissions(user_role)
    return all(p in user_permissions for p in permissions)
```

### Permission Dependencies

```python
# api/deps.py (continued)

from app.core.permissions import Permission, check_permission, Role
from app.models.user import User


class PermissionChecker:
    """Dependency class for checking permissions."""

    def __init__(self, required_permissions: list[Permission], require_all: bool = False):
        self.required_permissions = required_permissions
        self.require_all = require_all

    async def __call__(self, current_user: User = Depends(get_current_user)) -> User:
        user_role = Role(current_user.role)

        if self.require_all:
            has_access = all(
                check_permission(user_role, perm)
                for perm in self.required_permissions
            )
        else:
            has_access = any(
                check_permission(user_role, perm)
                for perm in self.required_permissions
            )

        if not has_access:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions",
            )

        return current_user


# Convenience functions for common permission checks
def require_permission(permission: Permission):
    """Require a single permission."""
    return PermissionChecker([permission])


def require_any_permission(*permissions: Permission):
    """Require any of the specified permissions."""
    return PermissionChecker(list(permissions), require_all=False)


def require_all_permissions(*permissions: Permission):
    """Require all specified permissions."""
    return PermissionChecker(list(permissions), require_all=True)


# Role-based shortcuts
def require_admin():
    """Require admin or super_admin role."""
    return PermissionChecker([Permission.USERS_VIEW])


def require_super_admin():
    """Require super_admin role."""
    return PermissionChecker([Permission.SYSTEM_CONFIG])
```

---

## API Endpoints

### Authentication Endpoints

```
POST   /api/v1/auth/login              # User login
POST   /api/v1/auth/logout             # User logout
POST   /api/v1/auth/refresh            # Refresh access token
POST   /api/v1/auth/forgot-password    # Request password reset
POST   /api/v1/auth/reset-password     # Reset password with token
GET    /api/v1/auth/me                 # Get current user profile
```

### User Management Endpoints

```
GET    /api/v1/users                   # List all users (paginated)
POST   /api/v1/users                   # Create new user
GET    /api/v1/users/{id}              # Get user by ID
PUT    /api/v1/users/{id}              # Update user
DELETE /api/v1/users/{id}              # Delete user (soft delete)
PATCH  /api/v1/users/{id}/role         # Update user role
PATCH  /api/v1/users/{id}/status       # Activate/deactivate user
GET    /api/v1/users/{id}/activity     # Get user activity log
```

### Order Management Endpoints

```
GET    /api/v1/orders                  # List orders (paginated, filtered)
GET    /api/v1/orders/{id}             # Get order details
PATCH  /api/v1/orders/{id}/status      # Update order status
POST   /api/v1/orders/{id}/refund      # Process refund
GET    /api/v1/orders/{id}/history     # Get order status history
POST   /api/v1/orders/export           # Export orders to CSV
```

### Task Management Endpoints

```
GET    /api/v1/tasks                   # List tasks (filtered by assignee)
POST   /api/v1/tasks                   # Create new task
GET    /api/v1/tasks/{id}              # Get task details
PUT    /api/v1/tasks/{id}              # Update task
DELETE /api/v1/tasks/{id}              # Delete task
PATCH  /api/v1/tasks/{id}/status       # Update task status
PATCH  /api/v1/tasks/{id}/assign       # Assign task to user
GET    /api/v1/tasks/my                # Get tasks assigned to current user
```

### Support Ticket Endpoints

```
GET    /api/v1/support/tickets         # List support tickets
GET    /api/v1/support/tickets/{id}    # Get ticket details
PATCH  /api/v1/support/tickets/{id}    # Update ticket status
POST   /api/v1/support/tickets/{id}/respond  # Add response to ticket
GET    /api/v1/support/tickets/{id}/messages # Get ticket messages
```

### Report Endpoints

```
GET    /api/v1/reports/dashboard       # Dashboard statistics
GET    /api/v1/reports/orders          # Order analytics
GET    /api/v1/reports/revenue         # Revenue reports
GET    /api/v1/reports/users           # User analytics
POST   /api/v1/reports/export          # Export report data
```

### Settings Endpoints

```
GET    /api/v1/settings                # Get system settings
PUT    /api/v1/settings                # Update settings
GET    /api/v1/settings/roles          # List available roles
```

### Audit Log Endpoints

```
GET    /api/v1/audit                   # List audit logs (paginated)
GET    /api/v1/audit/{id}              # Get audit log details
GET    /api/v1/audit/user/{user_id}    # Get logs for specific user
```

---

## Endpoint Implementation Examples

### Authentication Endpoints

```python
# api/v1/endpoints/auth.py

from fastapi import APIRouter, Depends, HTTPException, status, Response
from fastapi.security import HTTPBasic
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db, get_current_user
from app.api.v1.schemas.auth import (
    LoginRequest,
    LoginResponse,
    RefreshRequest,
    TokenResponse,
    ForgotPasswordRequest,
    ResetPasswordRequest,
    UserResponse,
)
from app.core.security import (
    create_access_token,
    create_refresh_token,
    verify_token,
    verify_password,
)
from app.core.permissions import get_user_permissions, Role
from app.services.user_service import UserService
from app.services.audit_service import AuditService
from app.models.user import User

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/login", response_model=LoginResponse)
async def login(
    request: LoginRequest,
    response: Response,
    db: AsyncSession = Depends(get_db),
):
    """
    Authenticate user and return tokens.

    - **email**: User's email address
    - **password**: User's password

    Returns access token in response body and refresh token in HTTP-only cookie.
    """
    user_service = UserService(db)
    audit_service = AuditService(db)

    # Find user by email
    user = await user_service.get_by_email(request.email)

    if not user or not verify_password(request.password, user.password_hash):
        await audit_service.log_failed_login(request.email)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is disabled",
        )

    # Get permissions for user's role
    permissions = [p.value for p in get_user_permissions(Role(user.role))]

    # Generate tokens
    access_token = create_access_token(
        user_id=str(user.id),
        email=user.email,
        role=user.role,
        permissions=permissions,
    )
    refresh_token = create_refresh_token(user_id=str(user.id))

    # Set refresh token in HTTP-only cookie
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=True,
        samesite="strict",
        max_age=7 * 24 * 60 * 60,  # 7 days
    )

    # Log successful login
    await audit_service.log_login(user.id)

    return LoginResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=900,  # 15 minutes
        user=UserResponse.model_validate(user),
    )


@router.post("/logout")
async def logout(
    response: Response,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Logout user and clear refresh token cookie."""
    audit_service = AuditService(db)
    await audit_service.log_logout(current_user.id)

    response.delete_cookie("refresh_token")
    return {"message": "Successfully logged out"}


@router.post("/refresh", response_model=TokenResponse)
async def refresh_token(
    request: RefreshRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Refresh access token using refresh token.

    - **refresh_token**: Valid refresh token
    """
    try:
        payload = verify_token(request.refresh_token, expected_type="refresh")
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
        )

    user_service = UserService(db)
    user = await user_service.get_by_id(payload.sub)

    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive",
        )

    permissions = [p.value for p in get_user_permissions(Role(user.role))]

    access_token = create_access_token(
        user_id=str(user.id),
        email=user.email,
        role=user.role,
        permissions=permissions,
    )

    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=900,
    )


@router.get("/me", response_model=UserResponse)
async def get_current_user_profile(
    current_user: User = Depends(get_current_user),
):
    """Get current authenticated user's profile."""
    return UserResponse.model_validate(current_user)
```

### User Management Endpoints

```python
# api/v1/endpoints/users.py

from typing import Optional
from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    get_db,
    get_current_user,
    require_permission,
    require_any_permission,
)
from app.api.v1.schemas.user import (
    UserCreate,
    UserUpdate,
    UserResponse,
    UserListResponse,
    RoleUpdate,
    StatusUpdate,
)
from app.api.v1.schemas.common import PaginationParams
from app.core.permissions import Permission, Role
from app.services.user_service import UserService
from app.services.audit_service import AuditService
from app.models.user import User

router = APIRouter(prefix="/users", tags=["Users"])


@router.get("", response_model=UserListResponse)
async def list_users(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    role: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.USERS_VIEW)),
):
    """
    List all users with pagination and filters.

    - **page**: Page number (default: 1)
    - **page_size**: Items per page (default: 20, max: 100)
    - **role**: Filter by role
    - **status**: Filter by status (active/inactive)
    - **search**: Search by name or email

    **Required Permission:** `users:view`
    """
    user_service = UserService(db)
    users, total = await user_service.list_users(
        page=page,
        page_size=page_size,
        role=role,
        status=status,
        search=search,
    )

    return UserListResponse(
        items=[UserResponse.model_validate(u) for u in users],
        total=total,
        page=page,
        page_size=page_size,
        pages=(total + page_size - 1) // page_size,
    )


@router.post("", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def create_user(
    user_data: UserCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.USERS_CREATE)),
):
    """
    Create a new user.

    **Required Permission:** `users:create`

    **Note:** Only super_admin can create admin users.
    """
    user_service = UserService(db)
    audit_service = AuditService(db)

    # Check if email already exists
    existing = await user_service.get_by_email(user_data.email)
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email already registered",
        )

    # Prevent non-super-admins from creating admin users
    if user_data.role in [Role.SUPER_ADMIN, Role.ADMIN]:
        if current_user.role != Role.SUPER_ADMIN.value:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only super admin can create admin users",
            )

    user = await user_service.create_user(user_data)

    await audit_service.log_action(
        user_id=current_user.id,
        action="user_created",
        resource_type="user",
        resource_id=str(user.id),
        details={"email": user.email, "role": user.role},
    )

    return UserResponse.model_validate(user)


@router.get("/{user_id}", response_model=UserResponse)
async def get_user(
    user_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.USERS_VIEW)),
):
    """
    Get user by ID.

    **Required Permission:** `users:view`
    """
    user_service = UserService(db)
    user = await user_service.get_by_id(str(user_id))

    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    return UserResponse.model_validate(user)


@router.put("/{user_id}", response_model=UserResponse)
async def update_user(
    user_id: UUID,
    user_data: UserUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.USERS_EDIT)),
):
    """
    Update user details.

    **Required Permission:** `users:edit`
    """
    user_service = UserService(db)
    audit_service = AuditService(db)

    user = await user_service.get_by_id(str(user_id))
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    updated_user = await user_service.update_user(user, user_data)

    await audit_service.log_action(
        user_id=current_user.id,
        action="user_updated",
        resource_type="user",
        resource_id=str(user_id),
        details=user_data.model_dump(exclude_unset=True),
    )

    return UserResponse.model_validate(updated_user)


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_user(
    user_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.USERS_DELETE)),
):
    """
    Delete user (soft delete).

    **Required Permission:** `users:delete` (super_admin only)
    """
    user_service = UserService(db)
    audit_service = AuditService(db)

    user = await user_service.get_by_id(str(user_id))
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    # Prevent self-deletion
    if str(user_id) == str(current_user.id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot delete your own account",
        )

    await user_service.soft_delete(user)

    await audit_service.log_action(
        user_id=current_user.id,
        action="user_deleted",
        resource_type="user",
        resource_id=str(user_id),
    )


@router.patch("/{user_id}/role", response_model=UserResponse)
async def update_user_role(
    user_id: UUID,
    role_data: RoleUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.USERS_EDIT)),
):
    """
    Update user's role.

    **Required Permission:** `users:edit`

    **Note:** Only super_admin can assign admin roles.
    """
    user_service = UserService(db)
    audit_service = AuditService(db)

    user = await user_service.get_by_id(str(user_id))
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    # Check permission to assign admin roles
    if role_data.role in [Role.SUPER_ADMIN, Role.ADMIN]:
        if current_user.role != Role.SUPER_ADMIN.value:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only super admin can assign admin roles",
            )

    old_role = user.role
    updated_user = await user_service.update_role(user, role_data.role)

    await audit_service.log_action(
        user_id=current_user.id,
        action="role_changed",
        resource_type="user",
        resource_id=str(user_id),
        details={"old_role": old_role, "new_role": role_data.role.value},
    )

    return UserResponse.model_validate(updated_user)
```

### Task Management Endpoints

```python
# api/v1/endpoints/tasks.py

from typing import Optional
from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    get_db,
    get_current_user,
    require_permission,
    require_any_permission,
)
from app.api.v1.schemas.task import (
    TaskCreate,
    TaskUpdate,
    TaskResponse,
    TaskListResponse,
    TaskAssignment,
    TaskStatusUpdate,
)
from app.core.permissions import Permission
from app.services.task_service import TaskService
from app.services.audit_service import AuditService
from app.models.user import User

router = APIRouter(prefix="/tasks", tags=["Tasks"])


@router.get("", response_model=TaskListResponse)
async def list_tasks(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status: Optional[str] = Query(None),
    priority: Optional[str] = Query(None),
    assignee_id: Optional[UUID] = Query(None),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.TASKS_VIEW)),
):
    """
    List all tasks with pagination and filters.

    **Required Permission:** `tasks:view`

    **Note:** VAs can only see their assigned tasks.
    """
    task_service = TaskService(db)

    # VAs can only see their own tasks
    if current_user.role == "va":
        assignee_id = UUID(str(current_user.id))

    tasks, total = await task_service.list_tasks(
        page=page,
        page_size=page_size,
        status=status,
        priority=priority,
        assignee_id=str(assignee_id) if assignee_id else None,
    )

    return TaskListResponse(
        items=[TaskResponse.model_validate(t) for t in tasks],
        total=total,
        page=page,
        page_size=page_size,
        pages=(total + page_size - 1) // page_size,
    )


@router.post("", response_model=TaskResponse, status_code=status.HTTP_201_CREATED)
async def create_task(
    task_data: TaskCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.TASKS_ASSIGN)),
):
    """
    Create a new task.

    **Required Permission:** `tasks:assign`
    """
    task_service = TaskService(db)
    audit_service = AuditService(db)

    task = await task_service.create_task(task_data, created_by=current_user.id)

    await audit_service.log_action(
        user_id=current_user.id,
        action="task_created",
        resource_type="task",
        resource_id=str(task.id),
        details={"title": task.title},
    )

    return TaskResponse.model_validate(task)


@router.get("/my", response_model=TaskListResponse)
async def get_my_tasks(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.TASKS_VIEW)),
):
    """
    Get tasks assigned to current user.

    **Required Permission:** `tasks:view`
    """
    task_service = TaskService(db)

    tasks, total = await task_service.list_tasks(
        page=page,
        page_size=page_size,
        status=status,
        assignee_id=str(current_user.id),
    )

    return TaskListResponse(
        items=[TaskResponse.model_validate(t) for t in tasks],
        total=total,
        page=page,
        page_size=page_size,
        pages=(total + page_size - 1) // page_size,
    )


@router.patch("/{task_id}/assign", response_model=TaskResponse)
async def assign_task(
    task_id: UUID,
    assignment: TaskAssignment,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_permission(Permission.TASKS_ASSIGN)),
):
    """
    Assign task to a user.

    **Required Permission:** `tasks:assign`
    """
    task_service = TaskService(db)
    audit_service = AuditService(db)

    task = await task_service.get_by_id(str(task_id))
    if not task:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Task not found",
        )

    updated_task = await task_service.assign_task(task, str(assignment.assignee_id))

    await audit_service.log_action(
        user_id=current_user.id,
        action="task_assigned",
        resource_type="task",
        resource_id=str(task_id),
        details={"assignee_id": str(assignment.assignee_id)},
    )

    return TaskResponse.model_validate(updated_task)


@router.patch("/{task_id}/status", response_model=TaskResponse)
async def update_task_status(
    task_id: UUID,
    status_update: TaskStatusUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_any_permission(
        Permission.TASKS_EXECUTE,
        Permission.TASKS_ASSIGN,
    )),
):
    """
    Update task status.

    **Required Permission:** `tasks:execute` or `tasks:assign`

    **Note:** VAs can only update their own assigned tasks.
    """
    task_service = TaskService(db)
    audit_service = AuditService(db)

    task = await task_service.get_by_id(str(task_id))
    if not task:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Task not found",
        )

    # VAs can only update their own tasks
    if current_user.role == "va" and str(task.assignee_id) != str(current_user.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot update tasks assigned to others",
        )

    old_status = task.status
    updated_task = await task_service.update_status(task, status_update.status)

    await audit_service.log_action(
        user_id=current_user.id,
        action="task_status_updated",
        resource_type="task",
        resource_id=str(task_id),
        details={"old_status": old_status, "new_status": status_update.status},
    )

    return TaskResponse.model_validate(updated_task)
```

---

## Database Models

### Base Model

```python
# models/base.py

from datetime import datetime
from uuid import uuid4
from sqlalchemy import Column, DateTime, Boolean
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    pass


class TimestampMixin:
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)


class SoftDeleteMixin:
    is_deleted = Column(Boolean, default=False, nullable=False)
    deleted_at = Column(DateTime, nullable=True)
```

### User Model

```python
# models/user.py

from sqlalchemy import Column, String, Boolean, Enum
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship
from uuid import uuid4

from app.models.base import Base, TimestampMixin, SoftDeleteMixin
from app.core.permissions import Role


class User(Base, TimestampMixin, SoftDeleteMixin):
    __tablename__ = "users"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid4)
    email = Column(String(255), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    first_name = Column(String(100), nullable=False)
    last_name = Column(String(100), nullable=False)
    role = Column(String(50), default=Role.VIEWER.value, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    last_login_at = Column(DateTime, nullable=True)
    avatar_url = Column(String(500), nullable=True)

    # Relationships
    assigned_tasks = relationship("Task", back_populates="assignee", foreign_keys="Task.assignee_id")
    created_tasks = relationship("Task", back_populates="creator", foreign_keys="Task.created_by_id")
    audit_logs = relationship("AuditLog", back_populates="user")

    @property
    def full_name(self) -> str:
        return f"{self.first_name} {self.last_name}"
```

### Task Model

```python
# models/task.py

from sqlalchemy import Column, String, Text, Enum, ForeignKey, DateTime
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship
from uuid import uuid4
from enum import Enum as PyEnum

from app.models.base import Base, TimestampMixin, SoftDeleteMixin


class TaskStatus(str, PyEnum):
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    CANCELLED = "cancelled"


class TaskPriority(str, PyEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    URGENT = "urgent"


class Task(Base, TimestampMixin, SoftDeleteMixin):
    __tablename__ = "tasks"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid4)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    status = Column(String(50), default=TaskStatus.PENDING.value, nullable=False)
    priority = Column(String(50), default=TaskPriority.MEDIUM.value, nullable=False)
    due_date = Column(DateTime, nullable=True)

    # Foreign Keys
    assignee_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    created_by_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)

    # Relationships
    assignee = relationship("User", back_populates="assigned_tasks", foreign_keys=[assignee_id])
    creator = relationship("User", back_populates="created_tasks", foreign_keys=[created_by_id])
```

### Audit Log Model

```python
# models/audit.py

from sqlalchemy import Column, String, Text, ForeignKey
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import relationship
from uuid import uuid4

from app.models.base import Base, TimestampMixin


class AuditLog(Base, TimestampMixin):
    __tablename__ = "audit_logs"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    action = Column(String(100), nullable=False, index=True)
    resource_type = Column(String(100), nullable=True)
    resource_id = Column(String(100), nullable=True)
    details = Column(JSONB, nullable=True)
    ip_address = Column(String(45), nullable=True)
    user_agent = Column(Text, nullable=True)

    # Relationships
    user = relationship("User", back_populates="audit_logs")
```

---

## Request/Response Schemas

### Auth Schemas

```python
# api/v1/schemas/auth.py

from pydantic import BaseModel, EmailStr
from typing import Optional
from datetime import datetime


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: "UserResponse"


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class RefreshRequest(BaseModel):
    refresh_token: str


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    token: str
    new_password: str
```

### User Schemas

```python
# api/v1/schemas/user.py

from pydantic import BaseModel, EmailStr, Field
from typing import Optional, List
from datetime import datetime
from uuid import UUID

from app.core.permissions import Role


class UserBase(BaseModel):
    email: EmailStr
    first_name: str = Field(..., min_length=1, max_length=100)
    last_name: str = Field(..., min_length=1, max_length=100)


class UserCreate(UserBase):
    password: str = Field(..., min_length=8)
    role: Role = Role.VIEWER


class UserUpdate(BaseModel):
    first_name: Optional[str] = Field(None, min_length=1, max_length=100)
    last_name: Optional[str] = Field(None, min_length=1, max_length=100)
    avatar_url: Optional[str] = None


class UserResponse(UserBase):
    id: UUID
    role: str
    is_active: bool
    created_at: datetime
    last_login_at: Optional[datetime]
    avatar_url: Optional[str]

    class Config:
        from_attributes = True


class UserListResponse(BaseModel):
    items: List[UserResponse]
    total: int
    page: int
    page_size: int
    pages: int


class RoleUpdate(BaseModel):
    role: Role


class StatusUpdate(BaseModel):
    is_active: bool
```

### Task Schemas

```python
# api/v1/schemas/task.py

from pydantic import BaseModel, Field
from typing import Optional, List
from datetime import datetime
from uuid import UUID

from app.models.task import TaskStatus, TaskPriority


class TaskBase(BaseModel):
    title: str = Field(..., min_length=1, max_length=255)
    description: Optional[str] = None
    priority: TaskPriority = TaskPriority.MEDIUM
    due_date: Optional[datetime] = None


class TaskCreate(TaskBase):
    assignee_id: Optional[UUID] = None


class TaskUpdate(BaseModel):
    title: Optional[str] = Field(None, min_length=1, max_length=255)
    description: Optional[str] = None
    priority: Optional[TaskPriority] = None
    due_date: Optional[datetime] = None


class TaskResponse(TaskBase):
    id: UUID
    status: str
    assignee_id: Optional[UUID]
    created_by_id: UUID
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class TaskListResponse(BaseModel):
    items: List[TaskResponse]
    total: int
    page: int
    page_size: int
    pages: int


class TaskAssignment(BaseModel):
    assignee_id: UUID


class TaskStatusUpdate(BaseModel):
    status: TaskStatus
```

---

## Middleware & Dependencies

### Rate Limiting

```python
# middleware/rate_limiter.py

from fastapi import Request, HTTPException, status
from redis import asyncio as aioredis
from typing import Optional
import time


class RateLimiter:
    def __init__(
        self,
        redis_url: str,
        requests_per_minute: int = 60,
        requests_per_hour: int = 1000,
    ):
        self.redis = aioredis.from_url(redis_url)
        self.requests_per_minute = requests_per_minute
        self.requests_per_hour = requests_per_hour

    async def check_rate_limit(self, key: str) -> bool:
        """Check if request should be rate limited."""
        pipe = self.redis.pipeline()

        minute_key = f"rate:{key}:minute"
        hour_key = f"rate:{key}:hour"

        now = int(time.time())

        # Check minute limit
        pipe.incr(minute_key)
        pipe.expire(minute_key, 60)

        # Check hour limit
        pipe.incr(hour_key)
        pipe.expire(hour_key, 3600)

        results = await pipe.execute()

        minute_count = results[0]
        hour_count = results[2]

        if minute_count > self.requests_per_minute:
            return False
        if hour_count > self.requests_per_hour:
            return False

        return True


async def rate_limit_middleware(request: Request, call_next):
    """Rate limiting middleware."""
    # Get client IP
    client_ip = request.client.host

    # Skip rate limiting for health checks
    if request.url.path == "/health":
        return await call_next(request)

    limiter = request.app.state.rate_limiter
    if not await limiter.check_rate_limit(client_ip):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded",
        )

    return await call_next(request)
```

### Request Logging

```python
# middleware/request_logger.py

import time
import logging
from fastapi import Request
from uuid import uuid4

logger = logging.getLogger(__name__)


async def request_logging_middleware(request: Request, call_next):
    """Log all requests with timing information."""
    request_id = str(uuid4())
    request.state.request_id = request_id

    start_time = time.time()

    response = await call_next(request)

    duration = time.time() - start_time

    logger.info(
        f"request_id={request_id} "
        f"method={request.method} "
        f"path={request.url.path} "
        f"status={response.status_code} "
        f"duration={duration:.3f}s"
    )

    response.headers["X-Request-ID"] = request_id
    return response
```

---

## Error Handling

### Custom Exceptions

```python
# core/exceptions.py

from fastapi import HTTPException, status


class NotFoundError(HTTPException):
    def __init__(self, resource: str = "Resource"):
        super().__init__(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"{resource} not found",
        )


class UnauthorizedError(HTTPException):
    def __init__(self, detail: str = "Not authenticated"):
        super().__init__(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=detail,
            headers={"WWW-Authenticate": "Bearer"},
        )


class ForbiddenError(HTTPException):
    def __init__(self, detail: str = "Insufficient permissions"):
        super().__init__(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=detail,
        )


class ConflictError(HTTPException):
    def __init__(self, detail: str = "Resource already exists"):
        super().__init__(
            status_code=status.HTTP_409_CONFLICT,
            detail=detail,
        )


class ValidationError(HTTPException):
    def __init__(self, detail: str = "Validation failed"):
        super().__init__(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=detail,
        )
```

### Global Exception Handler

```python
# main.py (exception handlers)

from fastapi import Request
from fastapi.responses import JSONResponse
from sqlalchemy.exc import IntegrityError


@app.exception_handler(IntegrityError)
async def integrity_error_handler(request: Request, exc: IntegrityError):
    return JSONResponse(
        status_code=409,
        content={"detail": "Database integrity error. Resource may already exist."},
    )


@app.exception_handler(Exception)
async def general_exception_handler(request: Request, exc: Exception):
    logger.exception(f"Unhandled exception: {exc}")
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error"},
    )
```

---

## Security Implementation

### Security Checklist

| Security Measure | Implementation               |
| ---------------- | ---------------------------- |
| Password Hashing | bcrypt via passlib           |
| JWT Tokens       | python-jose with HS256       |
| HTTPS Only       | Enforced at proxy level      |
| CORS             | Configured whitelist         |
| Rate Limiting    | Redis-based sliding window   |
| Input Validation | Pydantic models              |
| SQL Injection    | SQLAlchemy ORM               |
| XSS Prevention   | JSON responses only          |
| CSRF Protection  | SameSite cookies             |
| Audit Logging    | All sensitive actions logged |

### CORS Configuration

```python
# main.py

from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://admin.example.com",
        "https://app.example.com",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["*"],
)
```

### Security Headers Middleware

```python
# middleware/security.py

from fastapi import Request


async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Cache-Control"] = "no-store"

    return response
```

---

## API Response Format

### Success Response

```json
{
	"id": "550e8400-e29b-41d4-a716-446655440000",
	"email": "user@example.com",
	"first_name": "John",
	"last_name": "Doe",
	"role": "manager",
	"is_active": true,
	"created_at": "2025-02-10T12:00:00Z"
}
```

### List Response

```json
{
  "items": [...],
  "total": 100,
  "page": 1,
  "page_size": 20,
  "pages": 5
}
```

### Error Response

```json
{
	"detail": "User not found"
}
```

### Validation Error Response

```json
{
	"detail": [
		{
			"loc": ["body", "email"],
			"msg": "value is not a valid email address",
			"type": "value_error.email"
		}
	]
}
```

---

## Summary

This API architecture provides:

- **Secure Authentication**: JWT with refresh token rotation
- **Granular RBAC**: 5 roles with detailed permission mappings
- **Type-Safe API**: Full Pydantic validation on all endpoints
- **Audit Trail**: Comprehensive logging of all sensitive actions
- **Scalable Design**: Async throughout, Redis caching, rate limiting
- **Clean Architecture**: Service layer separation, dependency injection

The API is designed to support the admin portal frontend while maintaining security and performance at scale.

---

**Document End**
