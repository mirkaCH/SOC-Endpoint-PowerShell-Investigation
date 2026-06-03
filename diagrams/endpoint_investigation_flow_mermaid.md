# Endpoint Investigation Flow Diagram

```mermaid
flowchart TD
    A[Partner reports suspicious PowerShell alert] --> B[Review endpoint and user details]
    B --> C[Check Event ID 4688 process creation]
    C --> D[Review parent-child process chain]
    D --> E{Authorised IT activity?}
    E -- Yes --> F[Document context and validate as possible false positive]
    E -- No / Unknown --> G[Check suspicious indicators]
    G --> H[Encoded PowerShell / external download / Temp executable]
    H --> I[Recommend containment and evidence preservation]
    I --> J[Escalate to SOC]
    J --> K[Document timeline, findings, actions, and next steps]
```
