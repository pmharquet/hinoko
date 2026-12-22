import { QueryClient } from '@tanstack/react-query'

// Offline, a request fails and says so, whether it reads or acts. By default it waits for the network without an error:
// a screen loads without end, and an action confirmed offline runs by itself once back online, whatever happened since.
const networkMode = 'always'

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
      networkMode,
      // Off by default in this mode.
      refetchOnReconnect: true,
    },
    mutations: { networkMode },
  },
})
