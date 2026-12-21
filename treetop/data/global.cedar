// Global policy kept in its own bundle module because it intentionally applies
// across every namespace and action.
@id("global.mreg_superadmin")
permit (
    principal in MREG::Group::"default-super-group",
    action,
    resource
);
