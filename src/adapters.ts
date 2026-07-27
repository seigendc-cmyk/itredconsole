import { Scope } from './domain.js';
export interface IdentityProviderAdapter {
  verifyLink(input: Scope & { verificationToken: string }): Promise<{ provider: 'FIREBASE'; subject: string }>;
}
export interface BillingAuthorityAdapter {
  requestPlanChange(input: Scope & { planId: string; billingPeriod: string }): Promise<{ requestId: string; status: 'PENDING' }>;
}
export interface DeliveryAuthorityAdapter {
  changeDeliveryStatus(input: Scope & { deliveryId: string; status: string; reason?: string }): Promise<{ acknowledgementId: string }>;
}
export interface InventoryApprovalAdapter {
  submitStocktake(input: Scope & { stocktakeId: string }): Promise<{ approvalRequestId: string; status: 'PENDING_APPROVAL' }>;
}
