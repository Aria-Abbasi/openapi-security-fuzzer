import type { Endpoint } from "../types";

export function coveragePercent(endpoints: ReadonlyArray<Endpoint>): number {
  if (endpoints.length === 0) {
    return 0;
  }
  const probed = endpoints.filter((endpoint) => endpoint.probed).length;
  return Math.round((probed / endpoints.length) * 1000) / 10;
}

export function totalRequests(endpoints: ReadonlyArray<Endpoint>): number {
  return endpoints.reduce((total, endpoint) => total + endpoint.request_count, 0);
}

export function totalMutations(endpoints: ReadonlyArray<Endpoint>): number {
  return endpoints.reduce((total, endpoint) => total + endpoint.mutation_count, 0);
}

export function authRequiredCount(endpoints: ReadonlyArray<Endpoint>): number {
  return endpoints.filter((endpoint) => endpoint.auth_required).length;
}
