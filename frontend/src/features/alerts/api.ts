import { useQuery } from '@tanstack/react-query'
import { request } from '../../api/client'
import type { Person } from '../../api/types'

/** Active users an alert can be given to. */
export const useAssignable = () =>
  useQuery({
    queryKey: ['users', 'assignable'],
    queryFn: () => request<Person[]>('/users/assignable'),
    staleTime: 60_000,
  })
