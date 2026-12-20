package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import dev.tsk.auth.core.account.SignInMethods;
import dev.tsk.auth.autoconfigure.user.UserFieldBinder;
import dev.tsk.auth.core.model.BaseUser;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** The admin API's view of a user: profile fields, global relationships and the permissions they add up to. */
final class AdminUserViews {

    private final RelationshipPort relationshipPort;
    private final RolePermissionPort rolePermissionPort;
    private final SignInMethods signInMethods;
    /** Optional: the application's own user fields (never the ones marked @Sensitive). */
    private UserFieldBinder fieldBinder;

    AdminUserViews(RelationshipPort relationshipPort, RolePermissionPort rolePermissionPort, SignInMethods signInMethods) {
        this.relationshipPort = relationshipPort;
        this.rolePermissionPort = rolePermissionPort;
        this.signInMethods = signInMethods;
    }

    void setUserFieldBinder(UserFieldBinder fieldBinder) { this.fieldBinder = fieldBinder; }

    Map<String, Object> toDto(BaseUser u) {
        Set<Relationship> globalRelationships =
                relationshipPort.findBySubjectAndResource(PrincipalRef.user(u.getId()), ResourceRef.global());
        List<Map<String, Object>> relationships = new ArrayList<>();
        Set<String> effectivePerms = new LinkedHashSet<>();
        for (Relationship r : globalRelationships) {
            relationships.add(Map.of("id", r.id(), "role", r.role(), "effect", r.effect(),
                    "resourceType", r.resource().resourceType(), "resourceId", r.resource().resourceId()));
            // Display-only union of ALLOW-granted permissions; DENY relationships are shown in the
            // relationships list above but deliberately excluded here (they restrict, not grant).
            // Not authoritative — actual access decisions always go through PolicyEngine.
            if (!r.isDeny()) {
                for (Permission p : rolePermissionPort.permissionsForRole(r.role())) effectivePerms.add(p.toString());
            }
        }

        Map<String, Object> dto = new LinkedHashMap<>();
        dto.put("id", u.getId());
        dto.put("email", u.getEmail());
        dto.put("username", u.getUsername());
        dto.put("name", u.getName());
        dto.put("avatar", u.getAvatar());
        dto.put("providers", signInMethods.of(u.getId()));
        dto.put("status", u.getStatus());
        dto.put("relationships", relationships);
        dto.put("effectivePermissions", new ArrayList<>(effectivePerms));
        dto.put("createdAt", u.getCreatedAt());
        dto.put("lastLoginAt", u.getLastLoginAt());
        if (fieldBinder != null) dto.putAll(fieldBinder.read(u));
        return dto;
    }
}
