import { z } from "zod";
import {
  CustomersQuery,
  CustomersResponse,
  InvokeBody,
  InvokeHeaders,
  InvokeResponse,
  SecretsResponse,
  type RouteKey,
} from "@morphflag/sdk";
import type { SchemaRegistry } from "@morphflag/sdk";

const EmptyQuery = z.object({}).strict();

export const routeSchemas: SchemaRegistry = {
  customers: { request: CustomersQuery, response: CustomersResponse },
  secrets: { request: EmptyQuery, response: SecretsResponse },
  invoke: {
    request: z.object({ body: InvokeBody, headers: InvokeHeaders }).strict(),
    response: InvokeResponse,
  },
};

export const routeKeys: readonly RouteKey[] = ["customers", "secrets", "invoke"];
