#include "quack_mesh/reconcile_plan.hpp"

namespace quack_mesh {

std::string ReconcileOpToString(ReconcileOp) {
	return "UNIMPLEMENTED";
}

std::vector<ReconcileAction> ComputeReconcilePlan(const ReconcileStateSnapshot &,
                                                  const std::vector<DesiredLinkSpec> &,
                                                  const std::vector<DesiredDecision> &) {
	return {};
}

} // namespace quack_mesh
