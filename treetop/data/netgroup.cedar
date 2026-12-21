// Generated from the normalized MREG API policy snapshot. Do not edit by hand.

@id("MREG.generated.netgroup_ip_15650f937c59")
permit (
    principal in MREG::Group::"group/dummygroup",
    action in
        [MREG::Action::"host_create",
        MREG::Action::"host_update",
        MREG::Action::"host_delete",
        MREG::Action::"host_contacts_create",
        MREG::Action::"host_contacts_delete",
        MREG::Action::"ipaddress_create",
        MREG::Action::"ipaddress_update",
        MREG::Action::"ipaddress_delete",
        MREG::Action::"cname_update",
        MREG::Action::"cname_delete",
        MREG::Action::"hinfo_create",
        MREG::Action::"hinfo_update",
        MREG::Action::"hinfo_delete",
        MREG::Action::"loc_create",
        MREG::Action::"loc_update",
        MREG::Action::"loc_delete",
        MREG::Action::"mx_create",
        MREG::Action::"mx_update",
        MREG::Action::"mx_delete",
        MREG::Action::"naptr_create",
        MREG::Action::"naptr_update",
        MREG::Action::"naptr_delete",
        MREG::Action::"ptr_override_create",
        MREG::Action::"ptr_override_update",
        MREG::Action::"ptr_override_delete",
        MREG::Action::"sshfp_create",
        MREG::Action::"sshfp_update",
        MREG::Action::"sshfp_delete",
        MREG::Action::"srv_create",
        MREG::Action::"srv_update",
        MREG::Action::"srv_delete",
        MREG::Action::"txt_create",
        MREG::Action::"txt_update",
        MREG::Action::"txt_delete",
        MREG::Action::"bacnet_id_create",
        MREG::Action::"bacnet_id_update",
        MREG::Action::"bacnet_id_delete"],
    resource
)
when {
    resource has nameLabels &&
    resource.nameLabels.contains("netgroup_5ffe5b162fe5") &&
    resource has ip &&
    resource.ip.isInRange(ip("11.22.33.0/24"))
};

@id("MREG.generated.netgroup_hostname_72fdb3c3e854")
permit (
    principal in MREG::Group::"group/dummygroup",
    action in [MREG::Action::"cname_create", MREG::Action::"cname_rename"],
    resource is MREG::Cname
)
when {
    resource has nameLabels &&
    resource.nameLabels.contains("netgroup_5ffe5b162fe5")
};

@id("MREG.generated.netgroup_ip_da9a4b300599")
permit (
    principal in MREG::Group::"group/testgroup",
    action in
        [MREG::Action::"host_create",
        MREG::Action::"host_update",
        MREG::Action::"host_delete",
        MREG::Action::"host_contacts_create",
        MREG::Action::"host_contacts_delete",
        MREG::Action::"ipaddress_create",
        MREG::Action::"ipaddress_update",
        MREG::Action::"ipaddress_delete",
        MREG::Action::"cname_update",
        MREG::Action::"cname_delete",
        MREG::Action::"hinfo_create",
        MREG::Action::"hinfo_update",
        MREG::Action::"hinfo_delete",
        MREG::Action::"loc_create",
        MREG::Action::"loc_update",
        MREG::Action::"loc_delete",
        MREG::Action::"mx_create",
        MREG::Action::"mx_update",
        MREG::Action::"mx_delete",
        MREG::Action::"naptr_create",
        MREG::Action::"naptr_update",
        MREG::Action::"naptr_delete",
        MREG::Action::"ptr_override_create",
        MREG::Action::"ptr_override_update",
        MREG::Action::"ptr_override_delete",
        MREG::Action::"sshfp_create",
        MREG::Action::"sshfp_update",
        MREG::Action::"sshfp_delete",
        MREG::Action::"srv_create",
        MREG::Action::"srv_update",
        MREG::Action::"srv_delete",
        MREG::Action::"txt_create",
        MREG::Action::"txt_update",
        MREG::Action::"txt_delete",
        MREG::Action::"bacnet_id_create",
        MREG::Action::"bacnet_id_update",
        MREG::Action::"bacnet_id_delete"],
    resource
)
when {
    resource has nameLabels &&
    resource.nameLabels.contains("netgroup_5ffe5b162fe5") &&
    resource has ip &&
    resource.ip.isInRange(ip("10.0.0.0/24"))
};

@id("MREG.generated.netgroup_ip_e7ffd7d40a96")
permit (
    principal in MREG::Group::"group/testgroup",
    action in
        [MREG::Action::"host_create",
        MREG::Action::"host_update",
        MREG::Action::"host_delete",
        MREG::Action::"host_contacts_create",
        MREG::Action::"host_contacts_delete",
        MREG::Action::"ipaddress_create",
        MREG::Action::"ipaddress_update",
        MREG::Action::"ipaddress_delete",
        MREG::Action::"cname_update",
        MREG::Action::"cname_delete",
        MREG::Action::"hinfo_create",
        MREG::Action::"hinfo_update",
        MREG::Action::"hinfo_delete",
        MREG::Action::"loc_create",
        MREG::Action::"loc_update",
        MREG::Action::"loc_delete",
        MREG::Action::"mx_create",
        MREG::Action::"mx_update",
        MREG::Action::"mx_delete",
        MREG::Action::"naptr_create",
        MREG::Action::"naptr_update",
        MREG::Action::"naptr_delete",
        MREG::Action::"ptr_override_create",
        MREG::Action::"ptr_override_update",
        MREG::Action::"ptr_override_delete",
        MREG::Action::"sshfp_create",
        MREG::Action::"sshfp_update",
        MREG::Action::"sshfp_delete",
        MREG::Action::"srv_create",
        MREG::Action::"srv_update",
        MREG::Action::"srv_delete",
        MREG::Action::"txt_create",
        MREG::Action::"txt_update",
        MREG::Action::"txt_delete",
        MREG::Action::"bacnet_id_create",
        MREG::Action::"bacnet_id_update",
        MREG::Action::"bacnet_id_delete"],
    resource
)
when {
    resource has nameLabels &&
    resource.nameLabels.contains("netgroup_5ffe5b162fe5") &&
    resource has ip &&
    resource.ip.isInRange(ip("10.1.0.0/25"))
};

@id("MREG.generated.netgroup_ip_9e7cca1b2213")
permit (
    principal in MREG::Group::"group/testgroup",
    action in
        [MREG::Action::"host_create",
        MREG::Action::"host_update",
        MREG::Action::"host_delete",
        MREG::Action::"host_contacts_create",
        MREG::Action::"host_contacts_delete",
        MREG::Action::"ipaddress_create",
        MREG::Action::"ipaddress_update",
        MREG::Action::"ipaddress_delete",
        MREG::Action::"cname_update",
        MREG::Action::"cname_delete",
        MREG::Action::"hinfo_create",
        MREG::Action::"hinfo_update",
        MREG::Action::"hinfo_delete",
        MREG::Action::"loc_create",
        MREG::Action::"loc_update",
        MREG::Action::"loc_delete",
        MREG::Action::"mx_create",
        MREG::Action::"mx_update",
        MREG::Action::"mx_delete",
        MREG::Action::"naptr_create",
        MREG::Action::"naptr_update",
        MREG::Action::"naptr_delete",
        MREG::Action::"ptr_override_create",
        MREG::Action::"ptr_override_update",
        MREG::Action::"ptr_override_delete",
        MREG::Action::"sshfp_create",
        MREG::Action::"sshfp_update",
        MREG::Action::"sshfp_delete",
        MREG::Action::"srv_create",
        MREG::Action::"srv_update",
        MREG::Action::"srv_delete",
        MREG::Action::"txt_create",
        MREG::Action::"txt_update",
        MREG::Action::"txt_delete",
        MREG::Action::"bacnet_id_create",
        MREG::Action::"bacnet_id_update",
        MREG::Action::"bacnet_id_delete"],
    resource
)
when {
    resource has nameLabels &&
    resource.nameLabels.contains("netgroup_5ffe5b162fe5") &&
    resource has ip &&
    resource.ip.isInRange(ip("192.168.1.0/24"))
};

@id("MREG.generated.netgroup_ip_9d20c57c05ec")
permit (
    principal in MREG::Group::"group/testgroup",
    action in
        [MREG::Action::"host_create",
        MREG::Action::"host_update",
        MREG::Action::"host_delete",
        MREG::Action::"host_contacts_create",
        MREG::Action::"host_contacts_delete",
        MREG::Action::"ipaddress_create",
        MREG::Action::"ipaddress_update",
        MREG::Action::"ipaddress_delete",
        MREG::Action::"cname_update",
        MREG::Action::"cname_delete",
        MREG::Action::"hinfo_create",
        MREG::Action::"hinfo_update",
        MREG::Action::"hinfo_delete",
        MREG::Action::"loc_create",
        MREG::Action::"loc_update",
        MREG::Action::"loc_delete",
        MREG::Action::"mx_create",
        MREG::Action::"mx_update",
        MREG::Action::"mx_delete",
        MREG::Action::"naptr_create",
        MREG::Action::"naptr_update",
        MREG::Action::"naptr_delete",
        MREG::Action::"ptr_override_create",
        MREG::Action::"ptr_override_update",
        MREG::Action::"ptr_override_delete",
        MREG::Action::"sshfp_create",
        MREG::Action::"sshfp_update",
        MREG::Action::"sshfp_delete",
        MREG::Action::"srv_create",
        MREG::Action::"srv_update",
        MREG::Action::"srv_delete",
        MREG::Action::"txt_create",
        MREG::Action::"txt_update",
        MREG::Action::"txt_delete",
        MREG::Action::"bacnet_id_create",
        MREG::Action::"bacnet_id_update",
        MREG::Action::"bacnet_id_delete"],
    resource
)
when {
    resource has nameLabels &&
    resource.nameLabels.contains("netgroup_5ffe5b162fe5") &&
    resource has ip &&
    resource.ip.isInRange(ip("192.168.2.1/32"))
};

@id("MREG.generated.netgroup_ip_65a25f5eb605")
permit (
    principal in MREG::Group::"group/testgroup",
    action in
        [MREG::Action::"host_create",
        MREG::Action::"host_update",
        MREG::Action::"host_delete",
        MREG::Action::"host_contacts_create",
        MREG::Action::"host_contacts_delete",
        MREG::Action::"ipaddress_create",
        MREG::Action::"ipaddress_update",
        MREG::Action::"ipaddress_delete",
        MREG::Action::"cname_update",
        MREG::Action::"cname_delete",
        MREG::Action::"hinfo_create",
        MREG::Action::"hinfo_update",
        MREG::Action::"hinfo_delete",
        MREG::Action::"loc_create",
        MREG::Action::"loc_update",
        MREG::Action::"loc_delete",
        MREG::Action::"mx_create",
        MREG::Action::"mx_update",
        MREG::Action::"mx_delete",
        MREG::Action::"naptr_create",
        MREG::Action::"naptr_update",
        MREG::Action::"naptr_delete",
        MREG::Action::"ptr_override_create",
        MREG::Action::"ptr_override_update",
        MREG::Action::"ptr_override_delete",
        MREG::Action::"sshfp_create",
        MREG::Action::"sshfp_update",
        MREG::Action::"sshfp_delete",
        MREG::Action::"srv_create",
        MREG::Action::"srv_update",
        MREG::Action::"srv_delete",
        MREG::Action::"txt_create",
        MREG::Action::"txt_update",
        MREG::Action::"txt_delete",
        MREG::Action::"bacnet_id_create",
        MREG::Action::"bacnet_id_update",
        MREG::Action::"bacnet_id_delete"],
    resource
)
when {
    resource has nameLabels &&
    resource.nameLabels.contains("netgroup_5ffe5b162fe5") &&
    resource has ip &&
    resource.ip.isInRange(ip("2001:db8::/64"))
};

@id("MREG.generated.netgroup_ip_c2e2034623ed")
permit (
    principal in MREG::Group::"group/testgroup",
    action in
        [MREG::Action::"host_create",
        MREG::Action::"host_update",
        MREG::Action::"host_delete",
        MREG::Action::"host_contacts_create",
        MREG::Action::"host_contacts_delete",
        MREG::Action::"ipaddress_create",
        MREG::Action::"ipaddress_update",
        MREG::Action::"ipaddress_delete",
        MREG::Action::"cname_update",
        MREG::Action::"cname_delete",
        MREG::Action::"hinfo_create",
        MREG::Action::"hinfo_update",
        MREG::Action::"hinfo_delete",
        MREG::Action::"loc_create",
        MREG::Action::"loc_update",
        MREG::Action::"loc_delete",
        MREG::Action::"mx_create",
        MREG::Action::"mx_update",
        MREG::Action::"mx_delete",
        MREG::Action::"naptr_create",
        MREG::Action::"naptr_update",
        MREG::Action::"naptr_delete",
        MREG::Action::"ptr_override_create",
        MREG::Action::"ptr_override_update",
        MREG::Action::"ptr_override_delete",
        MREG::Action::"sshfp_create",
        MREG::Action::"sshfp_update",
        MREG::Action::"sshfp_delete",
        MREG::Action::"srv_create",
        MREG::Action::"srv_update",
        MREG::Action::"srv_delete",
        MREG::Action::"txt_create",
        MREG::Action::"txt_update",
        MREG::Action::"txt_delete",
        MREG::Action::"bacnet_id_create",
        MREG::Action::"bacnet_id_update",
        MREG::Action::"bacnet_id_delete"],
    resource
)
when {
    resource has nameLabels &&
    resource.nameLabels.contains("netgroup_5ffe5b162fe5") &&
    resource has ip &&
    resource.ip.isInRange(ip("2002:db9::/64"))
};

@id("MREG.generated.netgroup_hostname_06d46be4843b")
permit (
    principal in MREG::Group::"group/testgroup",
    action in [MREG::Action::"cname_create", MREG::Action::"cname_rename"],
    resource is MREG::Cname
)
when {
    resource has nameLabels &&
    resource.nameLabels.contains("netgroup_5ffe5b162fe5")
};

@id("MREG.generated.netgroup_ip_f9fd228488e0")
permit (
    principal in MREG::Group::"group/webadmins",
    action in
        [MREG::Action::"host_create",
        MREG::Action::"host_update",
        MREG::Action::"host_delete",
        MREG::Action::"host_contacts_create",
        MREG::Action::"host_contacts_delete",
        MREG::Action::"ipaddress_create",
        MREG::Action::"ipaddress_update",
        MREG::Action::"ipaddress_delete",
        MREG::Action::"cname_update",
        MREG::Action::"cname_delete",
        MREG::Action::"hinfo_create",
        MREG::Action::"hinfo_update",
        MREG::Action::"hinfo_delete",
        MREG::Action::"loc_create",
        MREG::Action::"loc_update",
        MREG::Action::"loc_delete",
        MREG::Action::"mx_create",
        MREG::Action::"mx_update",
        MREG::Action::"mx_delete",
        MREG::Action::"naptr_create",
        MREG::Action::"naptr_update",
        MREG::Action::"naptr_delete",
        MREG::Action::"ptr_override_create",
        MREG::Action::"ptr_override_update",
        MREG::Action::"ptr_override_delete",
        MREG::Action::"sshfp_create",
        MREG::Action::"sshfp_update",
        MREG::Action::"sshfp_delete",
        MREG::Action::"srv_create",
        MREG::Action::"srv_update",
        MREG::Action::"srv_delete",
        MREG::Action::"txt_create",
        MREG::Action::"txt_update",
        MREG::Action::"txt_delete",
        MREG::Action::"bacnet_id_create",
        MREG::Action::"bacnet_id_update",
        MREG::Action::"bacnet_id_delete"],
    resource
)
when {
    resource has nameLabels &&
    resource.nameLabels.contains("netgroup_59e04f6ba652") &&
    resource has ip &&
    resource.ip.isInRange(ip("192.168.1.0/24"))
};

@id("MREG.generated.netgroup_hostname_aaad0655b4b3")
permit (
    principal in MREG::Group::"group/webadmins",
    action in [MREG::Action::"cname_create", MREG::Action::"cname_rename"],
    resource is MREG::Cname
)
when {
    resource has nameLabels &&
    resource.nameLabels.contains("netgroup_59e04f6ba652")
};

@id("MREG.generated.netgroup_network_828db597e176")
permit (
    principal in MREG::Group::"group/dummygroup",
    action in
        [MREG::Action::"community_create",
        MREG::Action::"community_update",
        MREG::Action::"community_delete",
        MREG::Action::"host_community_mapping_create",
        MREG::Action::"host_community_mapping_delete"],
    resource
)
when {
    resource has network &&
    ["11.22.33.0/24"].contains(resource.network)
};

@id("MREG.generated.netgroup_network_781caa6738a6")
permit (
    principal in MREG::Group::"group/testgroup",
    action in
        [MREG::Action::"community_create",
        MREG::Action::"community_update",
        MREG::Action::"community_delete",
        MREG::Action::"host_community_mapping_create",
        MREG::Action::"host_community_mapping_delete"],
    resource
)
when {
    resource has network &&
    ["10.0.0.0/24",
     "10.1.0.0/25",
     "192.168.1.0/24",
     "192.168.2.1/32",
     "2001:db8::/64",
     "2002:db9::/64"].contains(resource.network)
};

@id("MREG.generated.netgroup_network_b04d124aeecc")
permit (
    principal in MREG::Group::"group/webadmins",
    action in
        [MREG::Action::"community_create",
        MREG::Action::"community_update",
        MREG::Action::"community_delete",
        MREG::Action::"host_community_mapping_create",
        MREG::Action::"host_community_mapping_delete"],
    resource
)
when {
    resource has network &&
    ["192.168.1.0/24"].contains(resource.network)
};

@id("MREG.generated.hostpolicy_role_60a0ff2c143e")
permit (
    principal in MREG::Group::"group/dummygroup",
    action == MREG::Action::"hostpolicy_role_host_membership_update",
    resource == MREG::HostPolicyRole::"role1"
)
when {
    resource has roleBinding &&
    resource.roleBinding == "d410e9c3e7141d230ef9a3da250f32cdd33223a1380bcf003c501cee88c710b3" &&
    resource has nameLabels &&
    resource.nameLabels.contains("netgroup_5ffe5b162fe5") &&
    resource has ip &&
    resource.ip.isInRange(ip("11.22.33.0/24"))
};

@id("MREG.generated.hostpolicy_role_8f06823dc09b")
permit (
    principal in MREG::Group::"group/testgroup",
    action == MREG::Action::"hostpolicy_role_host_membership_update",
    resource == MREG::HostPolicyRole::"role1"
)
when {
    resource has roleBinding &&
    resource.roleBinding == "d410e9c3e7141d230ef9a3da250f32cdd33223a1380bcf003c501cee88c710b3" &&
    resource has nameLabels &&
    resource.nameLabels.contains("netgroup_5ffe5b162fe5") &&
    resource has ip &&
    resource.ip.isInRange(ip("10.0.0.0/24"))
};

@id("MREG.generated.hostpolicy_role_d46b158d0a2f")
permit (
    principal in MREG::Group::"group/testgroup",
    action == MREG::Action::"hostpolicy_role_host_membership_update",
    resource == MREG::HostPolicyRole::"role1"
)
when {
    resource has roleBinding &&
    resource.roleBinding == "d410e9c3e7141d230ef9a3da250f32cdd33223a1380bcf003c501cee88c710b3" &&
    resource has nameLabels &&
    resource.nameLabels.contains("netgroup_5ffe5b162fe5") &&
    resource has ip &&
    resource.ip.isInRange(ip("10.1.0.0/25"))
};

@id("MREG.generated.hostpolicy_role_0f5eeebbed33")
permit (
    principal in MREG::Group::"group/testgroup",
    action == MREG::Action::"hostpolicy_role_host_membership_update",
    resource == MREG::HostPolicyRole::"role1"
)
when {
    resource has roleBinding &&
    resource.roleBinding == "d410e9c3e7141d230ef9a3da250f32cdd33223a1380bcf003c501cee88c710b3" &&
    resource has nameLabels &&
    resource.nameLabels.contains("netgroup_5ffe5b162fe5") &&
    resource has ip &&
    resource.ip.isInRange(ip("192.168.1.0/24"))
};

@id("MREG.generated.hostpolicy_role_3184d25aaedf")
permit (
    principal in MREG::Group::"group/testgroup",
    action == MREG::Action::"hostpolicy_role_host_membership_update",
    resource == MREG::HostPolicyRole::"role1"
)
when {
    resource has roleBinding &&
    resource.roleBinding == "d410e9c3e7141d230ef9a3da250f32cdd33223a1380bcf003c501cee88c710b3" &&
    resource has nameLabels &&
    resource.nameLabels.contains("netgroup_5ffe5b162fe5") &&
    resource has ip &&
    resource.ip.isInRange(ip("192.168.2.1/32"))
};

@id("MREG.generated.hostpolicy_role_c957a24c869b")
permit (
    principal in MREG::Group::"group/testgroup",
    action == MREG::Action::"hostpolicy_role_host_membership_update",
    resource == MREG::HostPolicyRole::"role1"
)
when {
    resource has roleBinding &&
    resource.roleBinding == "d410e9c3e7141d230ef9a3da250f32cdd33223a1380bcf003c501cee88c710b3" &&
    resource has nameLabels &&
    resource.nameLabels.contains("netgroup_5ffe5b162fe5") &&
    resource has ip &&
    resource.ip.isInRange(ip("2001:db8::/64"))
};

@id("MREG.generated.hostpolicy_role_152943c77058")
permit (
    principal in MREG::Group::"group/testgroup",
    action == MREG::Action::"hostpolicy_role_host_membership_update",
    resource == MREG::HostPolicyRole::"role1"
)
when {
    resource has roleBinding &&
    resource.roleBinding == "d410e9c3e7141d230ef9a3da250f32cdd33223a1380bcf003c501cee88c710b3" &&
    resource has nameLabels &&
    resource.nameLabels.contains("netgroup_5ffe5b162fe5") &&
    resource has ip &&
    resource.ip.isInRange(ip("2002:db9::/64"))
};

@id("MREG.generated.hostpolicy_role_c1cad9694c22")
permit (
    principal in MREG::Group::"group/webadmins",
    action == MREG::Action::"hostpolicy_role_host_membership_update",
    resource == MREG::HostPolicyRole::"web"
)
when {
    resource has roleBinding &&
    resource.roleBinding == "739ec88140c5646ea9b1d1f1c4c376948b467806f96ad58b8ecf0f42f656e3b2" &&
    resource has nameLabels &&
    resource.nameLabels.contains("netgroup_59e04f6ba652") &&
    resource has ip &&
    resource.ip.isInRange(ip("192.168.1.0/24"))
};
